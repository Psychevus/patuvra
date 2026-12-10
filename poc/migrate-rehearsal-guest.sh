#!/usr/bin/env bash
# Inside the install-test VM (poc/migrate-rehearsal.sh runs it as root): the live upgrade, step by step.
#   /opt/old-platform   the code the live installation runs (installed here the way it was installed there)
#   /opt/patuvra.bundle this repository; cloned to /opt/patuvra
#   OLD_ID              the old install-path identifier; FROM and TO: commits in this repository
# Every step is recorded in /var/lib/paas-test/migrate; a failed step prints the end of its output.
set -uo pipefail
OLD=/opt/old-platform; NEWREPO=/opt/patuvra
OLD_ID=${OLD_ID:?}; FROM=${FROM:?}; TO=${TO:?}
OUT=/var/lib/paas-test/migrate; mkdir -p "$OUT"
KEYS=/root/.rehearsal; FAILS=0; N=0
export DEBIAN_FRONTEND=noninteractive

step() {
  local name=$1; shift
  N=$((N + 1)); local log t0 rc; log=$(printf '%s/%02d.log' "$OUT" "$N"); t0=$(date +%s)
  : >"$log"
  ( set -euo pipefail; "$@" ) >>"$log" 2>&1; rc=$?
  if [[ $rc == 0 ]]; then printf 'ok    %2d  %s (%ss)\n' "$N" "$name" "$(($(date +%s) - t0))"
  else
    printf 'FAIL  %2d  %s (%ss)\n' "$N" "$name" "$(($(date +%s) - t0))"; tail -n 30 "$log" | sed 's/^/        | /'
    FAILS=$((FAILS + 1))
  fi
}
wait_for() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }
new_id() { python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import product; print(product.PRODUCT["id"])' "$NEWREPO/pctl"; }
serving() {     # app/env pairs whose containers all run and are healthy (the same rule as host/upgrade.sh)
  pctl --json status 2>/dev/null | python3 -I -c 'import json, sys
for a in json.load(sys.stdin).get("apps", []):
    cs = a.get("containers") or []
    if cs and all(c.get("state") == "running" and c.get("health") in (None, "healthy") for c in cs):
        print(a["app"] + "/" + a["env"])' | sort
}
apps() { docker ps --filter label=paas.app --format '{{.ID}} {{.Names}}' | sort; }
agent_ok() {    # agent_ok USER: key login as that account, and its pctl rule through sudo
  ssh -i "$KEYS/agent" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
    "$1@127.0.0.1" 'sudo -n pctl status >/dev/null && echo agent-ok' | grep -qx agent-ok
}
three_serve() { local i; for i in $(seq 1 120); do [[ $(serving | wc -l) -ge 3 ]] && return 0; sleep 1; done; serving; return 1; }
expect_serving() { local s; s=$(serving); [[ $s == "$(cat "$OUT/serving.before")" ]] || { echo "serving now:"; echo "$s"; echo "before:"; cat "$OUT/serving.before"; return 1; }; }

# ---------------------------------------------------------------- the old installation, as on the live server
old_install() {
  # on the live server since its setup (the old bootstrap never installed it; install.sh's harden() does)
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends fail2ban >/dev/null
  systemctl enable -q fail2ban; systemctl restart fail2ban
  wait_for 30 systemctl is-active -q fail2ban
  cd "$OLD"
  PAAS_MODE=poc PAAS_MANAGE_UFW=1 host/bootstrap.sh
  bash poc/seed.sh
  PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 PAAS_MODE=poc PAAS_MANAGE_UFW=1 host/bootstrap.sh
  pctl reconcile
  three_serve
  [[ -d /usr/local/lib/$OLD_ID ]]
  id "$OLD_ID-agent"
}
old_ssh() {     # the owner's and the agent's keys, then key-only login, as ssh-access.sh left them on the server
  install -d -m 0700 "$KEYS"
  [[ -f $KEYS/admin ]] || ssh-keygen -q -t ed25519 -N '' -C rehearsal-admin -f "$KEYS/admin"
  [[ -f $KEYS/agent ]] || ssh-keygen -q -t ed25519 -N '' -C rehearsal-agent -f "$KEYS/agent"
  bash "$OLD/host/ssh-access.sh" install-keys "$KEYS/admin.pub" "$KEYS/agent.pub"
  install -m 0600 "$OLD/host/files/ssh/01-$OLD_ID-auth.conf" "/etc/ssh/sshd_config.d/01-$OLD_ID-auth.conf"
  sshd -t
  if systemctl is-active -q ssh.service; then systemctl reload ssh.service; fi
  agent_ok "$OLD_ID-agent"
}
before() {
  serving > "$OUT/serving.before"; apps > "$OUT/apps.before"
  systemctl list-units --no-legend --state=active 'paas-*.timer' | awk '{print $1}' | sort > "$OUT/timers.before"
  pctl --json version > "$OUT/version.before"
  pctl --json status | python3 -I -c 'import json, sys
print(" ".join(a["app"] + "/" + a["env"] + "=" + a["release"] for a in json.load(sys.stdin)["apps"]))' > "$OUT/releases.before"
  cat "$OUT/serving.before"
  [[ $(wc -l < "$OUT/serving.before") -ge 3 ]]
}

# ---------------------------------------------------------------- the move
new_checkout() {
  rm -rf "$NEWREPO"; git clone -q /opt/patuvra.bundle "$NEWREPO"
  git -C "$NEWREPO" cat-file -e "$FROM^{commit}"; git -C "$NEWREPO" cat-file -e "$TO^{commit}"
  git -C "$NEWREPO" -c advice.detachedHead=false checkout -q --detach "$TO"
  git -C "$NEWREPO" tag -f rehearsal-target "$TO" >/dev/null
  [[ $(new_id) != "$OLD_ID" ]]
  install -m 0700 "$NEWREPO/host/migrate-id.sh" /root/migrate-id.sh      # the way back needs it after any checkout
  bash "$NEWREPO/host/preflight.sh" || true                               # for the record
}
fingerprint() { find /usr/local/lib /usr/local/share /usr/local/sbin /etc/ssh /etc/sudoers.d /etc/audit/rules.d /etc/systemd/system /etc/passwd \
  -printf '%p %m %s %l\n' 2>/dev/null | sort | sha256sum; }
migrate_plan() {
  local f o; f=$(fingerprint)
  o=$(bash "$NEWREPO/host/migrate-id.sh" "$OLD_ID"); echo "$o"
  [[ $(fingerprint) == "$f" ]] || { echo "the plan changed files"; return 1; }
  for w in "/usr/local/lib/$OLD_ID ->" "$OLD_ID-agent ->" "01-$(new_id)-auth.conf" "/etc/sudoers.d/$OLD_ID ->" "Nothing was changed"; do
    grep -qF -- "$w" <<<"$o" || { echo "missing in the plan: $w"; return 1; }
  done
}
migrate_apply() {
  local n; n=$(new_id)
  bash "$NEWREPO/host/migrate-id.sh" "$OLD_ID" --apply
  [[ ! -e /usr/local/lib/$OLD_ID && -f /usr/local/lib/$n/pctl.py ]]
  [[ $(readlink /usr/local/sbin/pctl) == /usr/local/lib/$n/pctl.py ]]
  ! id "$OLD_ID-agent" 2>/dev/null; id "$n-agent"
  [[ -d /var/lib/$n-agent ]]
  ! grep -rlsE "/usr/local/(lib|share)/$OLD_ID/" /etc/systemd/system/paas-*
  [[ ! -e /etc/sudoers.d/$OLD_ID && -f /etc/sudoers.d/$n ]]; visudo -c
  sshd -t
  agent_ok "$n-agent"
  ! agent_ok "$OLD_ID-agent"
  pctl status >/dev/null
  expect_serving
  [[ $(apps) == "$(cat "$OUT/apps.before")" ]] || { echo "containers changed"; apps; return 1; }
}
upgrade() {
  cd "$NEWREPO"
  rm -f "$OUT/version.after"
  ./install.sh --upgrade --to rehearsal-target --from "$FROM" --unsigned --yes
  pctl --json version | tee "$OUT/version.after"
  ! cmp -s "$OUT/version.before" "$OUT/version.after"
}
after() {
  local n; n=$(new_id)
  [[ -s $OUT/version.after ]] || { echo "the upgrade did not happen: nothing to check"; return 1; }
  expect_serving
  [[ $(apps) == "$(cat "$OUT/apps.before")" ]] || { echo "apps were restarted:"; apps; cat "$OUT/apps.before"; return 1; }
  comm -23 "$OUT/timers.before" <(systemctl list-units --no-legend --state=active 'paas-*.timer' | awk '{print $1}' | sort) > "$OUT/timers.lost"
  [[ ! -s $OUT/timers.lost ]] || { echo "timers no longer active:"; cat "$OUT/timers.lost"; return 1; }
  systemctl is-active paas-console.socket
  agent_ok "$n-agent"
  ! auditctl -l 2>/dev/null | grep -q -- "-k $OLD_ID\$"
  [[ -z $(grep -rlsE "/usr/local/(lib|share)/$OLD_ID/|\\b$OLD_ID-agent\\b" /etc/systemd/system /etc/ssh /etc/sudoers.d /etc/audit/rules.d /usr/local/sbin) ]]
  pctl doctor | tee "$OUT/doctor.after" || true
}
deploy_after() {   # the state repository the old version seeded still deploys: hello/staging to v2
  [[ -s $OUT/version.after ]] || { echo "the upgrade did not happen: nothing to check"; return 1; }
  . /root/poc-images.env
  cd /root/state && git pull -q
  python3 -I - "$V2" <<'PY'
import pathlib, re, sys
p = pathlib.Path("apps/hello/compose.yaml"); t = p.read_text()
p.write_text(re.sub(r"image: \S+", "image: " + sys.argv[1], t, count=1))
PY
  git commit -qam "rehearsal: hello to v2" && git push -q origin main
  pctl reconcile
  local was; was=$(grep -o 'hello/staging=[^ ]*' "$OUT/releases.before")
  for _ in $(seq 1 120); do
    now=$(pctl --json status | python3 -I -c 'import json, sys
print(next(("hello/staging=" + a["release"] for a in json.load(sys.stdin)["apps"] if a["app"] + "/" + a["env"] == "hello/staging"), ""))')
    [[ -n $now && $now != "$was" ]] && break; sleep 1
  done
  echo "staging: $was -> $now"; [[ $now != "$was" ]]
  three_serve
}

# ---------------------------------------------------------------- going back, as docs/upgrade.md says
back_code() {
  cd "$NEWREPO"
  git -c advice.detachedHead=false checkout -q --detach "$FROM"
  PAAS_MODE=production PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 PAAS_MANAGE_UFW=1 host/bootstrap.sh
  three_serve
  pctl --json version
}
back_names() {
  bash /root/migrate-id.sh "$OLD_ID" "$(new_id)" --back --apply
  cd "$OLD" && PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 PAAS_MODE=poc PAAS_MANAGE_UFW=1 host/bootstrap.sh
  [[ -f /usr/local/lib/$OLD_ID/pctl.py && $(readlink /usr/local/sbin/pctl) == /usr/local/lib/$OLD_ID/pctl.py ]]
  agent_ok "$OLD_ID-agent"
  three_serve
  pctl --json version
}

step "old version installed, three apps deployed"    old_install
step "old SSH: agent keys and key-only login"         old_ssh
step "before: what serves, containers, timers"        before
step "new checkout from the bundle"                   new_checkout
step "migrate-id: the plan changes nothing"           migrate_plan
step "migrate-id: names moved, apps untouched"        migrate_apply
step "upgrade --from the old commit"                  upgrade
step "after: same apps, no restart, timers, agent"    after
step "a deploy after the upgrade"                     deploy_after
step "back: the old commit under the new names"       back_code
step "back: the old names and the old tree"           back_names

echo
echo "migrate rehearsal: $((N - FAILS)) of $N steps passed; logs in $OUT"
exit $((FAILS > 0))
