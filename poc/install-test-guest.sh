#!/usr/bin/env bash
# The stranger's path, inside a fresh Ubuntu 24.04 or Debian 12 VM (poc/install-test.sh copies the tree to /opt/platform and
# runs this as root): the public installer, standalone setup, a first app from a signed commit, direct HTTPS
# with the proxy's own certificate authority, the audit, and removal. Every step is recorded; a failed step
# prints the end of its output and the run goes on where that still makes sense.
#   INSTALL_TEST_ONLY="ingress"   run only the steps whose name contains this text (on a VM that ran before)
set -uo pipefail
P=${PAAS_REPO:-/opt/platform}
DOMAIN=install-test.example
APP_HOST=hello.$DOMAIN
REG=127.0.0.1:5000
OUT=/srv/install-test; mkdir -p "$OUT"        # not under /var/lib/paas-*: a step here removes all of that ("uninstall with its data")
CA=/var/lib/private/paas-ingress/pki/authorities/local/root.crt
FAILS=0; N=0
export DEBIAN_FRONTEND=noninteractive

step() {   # step "name" function-or-command...
  local name=$1; shift
  [[ -z ${INSTALL_TEST_ONLY:-} || $name == *"$INSTALL_TEST_ONLY"* ]] || return 0
  N=$((N + 1)); local log t0 rc; log=$(printf '%s/%02d.log' "$OUT" "$N"); t0=$(date +%s)
  # Not `if ( ... )`: inside an if condition bash ignores set -e, and only the step's last command would count.
  # Appended (>>), so a `tee -a /dev/stderr` inside a step adds to the log instead of truncating it.
  : >"$log"
  ( set -euo pipefail; "$@" ) >>"$log" 2>&1; rc=$?
  if [[ $rc == 0 ]]; then
    printf 'ok    %2d  %s (%ss)\n' "$N" "$name" "$(($(date +%s) - t0))"
  else
    printf 'FAIL  %2d  %s (%ss)\n' "$N" "$name" "$(($(date +%s) - t0))"; tail -n 30 "$log" | sed 's/^/        | /'
    FAILS=$((FAILS + 1))
  fi
}
has() { grep -qF -- "$2" <<<"$1" || { echo "expected to find: $2"; echo "--- in:"; echo "$1"; return 1; }; }   # set -e stops the step here
seen() { local o; o=$(cat); printf '%s\n' "$o" >&2; grep "$@" <<<"$o"; }   # cmd | seen -q x: grep all of it, show it, no SIGPIPE
json() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }
wait_for() {   # wait_for SECONDS command...
  local n=$1; shift
  for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  "$@"
}

# ---------------------------------------------------------------- the installer
SSH2=47022
ssh_second_port() {   # SSH on a second port before anything is installed: the firewall and the audit must follow it
  printf 'Port 22\nPort %s\n' "$SSH2" >/etc/ssh/sshd_config.d/10-install-test-port.conf
  sshd -t
  systemctl daemon-reload
  if systemctl is-active -q ssh.socket; then systemctl restart ssh.socket; else systemctl reload ssh; fi
  wait_for 20 bash -c "ss -Htln | awk '{print \$4}' | grep -qE ':$SSH2\$'"
  . "$P/host/ssh-ports.sh"; [[ $(ssh_ports) == "22 $SSH2" ]] || { ssh_ports; return 1; }
}
ssh_ports_followed() {
  ufw status | seen -qE "^$SSH2/tcp +ALLOW"
  grep -E '^allowed_public_ports = \[22, '"$SSH2"'\]' /etc/paas/platform.toml
  local a; a=$(pctl --json audit || true)
  [[ $(json '[f for f in d.get("findings", []) if f.get("kind") == "exposed_socket" and ":'"$SSH2"'" in f.get("detail", "")]' <<<"$a") == "[]" ]] \
    || { echo "$a"; return 1; }
}
installer_check() {    # a clean server passes: what the installer sets up itself is listed as "todo", not as a failure
  cd "$P"; local c; c=$(./install.sh --check); echo "$c"
  has "$c" "This host is ready"
  [[ ! -e /usr/local/sbin/pctl && ! -e /etc/paas ]]
  ! ufw status | seen -q "Status: active" || return 1
}
installer_run() {
  cd "$P"; ./install.sh --domain "$DOMAIN" --name "Install Test" --yes
  pctl version
  grep -q "^domain = \"$DOMAIN\"" /etc/paas/platform.toml
  grep -q '^instance_name = "Install Test"' /etc/paas/platform.toml                # it said "Ubuntu" up to 0.25 (UPG-15)
  systemctl is-active -q docker
  [[ $(systemctl is-enabled paas-reconcile.timer 2>/dev/null) != enabled ]]      # automation waits for --finish
  ufw status | seen -q "Status: active"
}
installer_again() {                                                               # idempotent, keeps platform.toml
  cd "$P"; local before; before=$(sha256sum /etc/paas/platform.toml)
  ./install.sh --domain other.example --yes
  [[ $(sha256sum /etc/paas/platform.toml) == "$before" ]]
  ./install.sh --check
}
budget_fits() {                                                                   # the budget is sized for this machine
  local total b; total=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
  b=$(sed -n 's/^memory_budget = "\([0-9]*\)m".*/\1/p' /etc/paas/platform.toml); echo "memory ${total} MB, budget ${b} MB"
  [[ -n $b ]] && (( b >= 512 && b < total - 1500 ))
}
finish_refused() {                                                                # no state repository yet
  cd "$P"; if ./install.sh --finish; then echo "--finish must refuse while repo_url is the example"; return 1; fi
}
guide_fresh() {
  local g; g=$(pctl guide); echo "$g"
  has "$g" "Next: Desired state has a home and a signing key"
  has "$g" "sudo pctl setup --apply"
}

# ---------------------------------------------------------------- standalone setup
setup_plan() { local s; s=$(pctl setup); echo "$s"; [[ ! -d /srv/git/state.git ]]; }
setup_apply() {
  pctl setup --apply
  [[ $(pctl --json setup | json 'd["todo"]') == 0 ]]
  git -c gpg.ssh.allowedSignersFile=/etc/paas/allowed_signers --git-dir=/srv/git/state.git verify-commit main
  curl -fsS "http://$REG/v2/" >/dev/null
  pctl setup --apply | seen -qi "nothing\|already"              # a second run changes nothing
}
finish() {
  cd "$P"; ./install.sh --finish
  [[ $(systemctl is-enabled paas-reconcile.timer) == enabled ]]
}
guide_after_setup() { local g; g=$(pctl guide); echo "$g"; has "$g" "Next: Visitors can reach your apps over HTTPS"; }
bridge_answers() {   # the console front starts as its unit starts it (python3 -I, user paas-console): 0.22.0's freeze
  local code                # could not, and no step here asked it anything (release gate 0.22.0 r1, R9-8)
  code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' http://127.0.0.1:7070/ || true); echo "GET / -> $code"
  [[ $code =~ ^(200|302|401)$ ]] || { journalctl -u paas-console.service -n 20 --no-pager || true; return 1; }
  [[ $(ps -o user= -p "$(systemctl show -p MainPID --value paas-console.service)") == paas-console ]]
}

# ---------------------------------------------------------------- a first app, from a signed commit
first_app() {
  docker build -q -t "$REG/testapp:v1" --build-arg APP_VERSION=v1 "$P/poc/testapp" >/dev/null
  docker push -q "$REG/testapp:v1" >/dev/null
  local image; image=$(docker inspect --format '{{index .RepoDigests 0}}' "$REG/testapp:v1")
  rm -rf /root/state; git clone -q /srv/git/state.git /root/state; cd /root/state
  git config user.name "Install Test"; git config user.email install-test@example.invalid
  git config gpg.format ssh; git config user.signingkey /etc/paas/keys/state-signing; git config commit.gpgsign true
  mkdir -p apps; cp -r "$P/examples/state/apps/other" apps/hello
  sed -i "s|__IMAGE__|$image|" apps/hello/compose.yaml
  sed -i "s|^name = \"other\"|name = \"hello\"|; s|other.poc.test|$APP_HOST|" apps/hello/paas.toml
  git add -A; git commit -q -m "hello: first release"; git push -q origin main
  pctl reconcile || true
  wait_for 120 curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/ || { pctl status; pctl doctor; return 1; }
  curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/ | seen -q '"version": "v1"'
}

# The platform's own memory with one app, measured the same way on every run (tools/bench/footprint.py) and judged
# against release/footprint-budget.json, in the two conditions a server is in (P-MEM-1): at rest, nobody using Bridge
# (the on-demand units stopped, as their idle timeouts leave them; their sockets stay), and with a page of Bridge
# just served. Up to 0.22.0 one measurement was taken in whatever state the steps before left: 0.22.0's gate r2 added
# a request to Bridge just before it, and its "platform" grew by the console's 60 MB.
guest_os() { (. /etc/os-release; echo "$ID $VERSION_ID"); }
# One JSON line of chosen fields: brief FILE [name=]dotted.path... (python3, which every supported OS has; jq is not on
# a fresh Debian 12, and r3 of the 0.23.0 gate lost three measurement steps to "jq: command not found")
brief() {
  python3 -I - "$@" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
out = {}
for spec in sys.argv[2:]:
    name, _, path = spec.partition("=")
    v = doc
    for part in (path or name).split("."):
        v = v[int(part)] if isinstance(v, list) else (v or {}).get(part)
    out[name] = v
print(json.dumps(out, separators=(",", ":")))
PY
}
footprint_at_rest() {
  systemctl stop paas-console.service paas-console-broker.service paas-hostctl.service paas-intake.service \
    paas-metrics-export.service 2>/dev/null || true
  sleep 3; local rc=0
  python3 -I "$P/tools/bench/footprint.py" --state at-rest --label "fresh install, one app, at rest, $(guest_os)" \
    --budget "$P/release/footprint-budget.json" --out "$OUT/footprint.json" >/dev/null || rc=$?
  brief "$OUT/footprint.json" 'state' 'platform=components.platform.median_mb' 'without_engine=without_engine.median_mb' \
    'units' 'budget=budget.checks'
  return "$rc"
}
footprint_bridge_open() {
  local R; R=$(pctl console --role read | grep -o 'k=[A-Za-z0-9_-]*' | cut -c3-)
  curl -fsS -o /dev/null -m 10 http://127.0.0.1:7070/
  curl -fsS -o /dev/null -m 30 -H "Authorization: Bearer $R" http://127.0.0.1:7070/api/overview
  sleep 8; local rc=0          # the broker's warm-up runs 4 s after it starts
  python3 -I "$P/tools/bench/footprint.py" --state bridge-open --label "fresh install, one app, Bridge open, $(guest_os)" \
    --budget "$P/release/footprint-budget.json" --out "$OUT/footprint-bridge.json" >/dev/null || rc=$?
  brief "$OUT/footprint-bridge.json" 'state' 'bridge=bridge_mb' 'units' 'budget=budget.checks'
  return "$rc"
}
deploy_latency() { # a signed commit pushed to the new release answering, five times (tools/bench/deploy_latency.py):
  # judged by its median (P-BENCH); pctl reconcile is started at once, so a timer's wait is not in it
  local rc=0
  python3 -I "$P/tools/bench/deploy_latency.py" --state /root/state --app hello --host "$APP_HOST" --registry "$REG" \
    --testapp "$P/poc/testapp" --runs 5 --label "fresh install, one app, $(guest_os)" --budget "$P/release/routine-budget.json" \
    --out "$OUT/deploy-latency.json" >/dev/null || rc=$?
  brief "$OUT/deploy-latency.json" 'completed' 'of' 'median_s' 'slowest_s' 'done_median_s' 'limit_s=budget.limit_s'
  return "$rc"
}
unit_memory() {    # each platform unit's memory peak over everything this run did (tools/bench/unit_memory.py): measured,
  # not judged; what the root timers' MemoryMax is to be set from (R11-13). systemd before 255 logs no peak: said so
  python3 -I "$P/tools/bench/unit_memory.py" --out "$OUT/unit-memory.json" >/dev/null
  brief "$OUT/unit-memory.json" 'systemd' 'logged_peaks' 'largest'
}
routine_cost() {   # CPU of every timer's command and their share of a core, judged (tools/bench/routine.py)
  local rc=0
  python3 -I "$P/tools/bench/routine.py" --runs 5 --label "fresh install, one app, $(guest_os)" \
    --budget "$P/release/routine-budget.json" --out "$OUT/routine.json" >/dev/null || rc=$?
  brief "$OUT/routine.json" 'core_pct' 'start=start.cpu_s' 'over=budget.over' 'failed=budget.failed' 'checks=budget.checks'
  return "$rc"
}
startup_cost() {   # what starting a command costs on this OS's Python (tools/bench/startup.py), measured, not judged: with the last release's
  # files, where they are here (poc/install-test.sh --compare-with), and then with this one's
  local last=(); [[ -d /opt/previous/pctl ]] && last=(--tree /opt/previous)
  python3 -I "$P/tools/bench/startup.py" ${last[@]+"${last[@]}"} --tree "$P" --runs 9 --label "$(guest_os)" --out "$OUT/startup.json" >/dev/null
  brief "$OUT/startup.json" 'pctl=trees.-1.pctl' 'bridge_pss_mb=trees.-1.resident.bridge_pss_mb' \
    'helpers_pss_mb=trees.-1.resident.helpers_pss_mb'
}

guard_cost() {     # what the Docker guard adds to an API call, judged (tools/bench/guard_overhead.py)
  python3 -I "$P/tools/bench/guard_overhead.py" --rounds 200 --runs 5 --budget "$P/release/routine-budget.json" --out "$OUT/guard.json"
}
pitr_time() {      # a point-in-time restore of 64 and 320 MiB, from WAL and from a base, judged (tools/bench/pitr_restore.py)
  docker image inspect mirror.gcr.io/library/postgres:17-alpine >/dev/null 2>&1 || docker pull -q mirror.gcr.io/library/postgres:17-alpine
  python3 -I "$P/tools/bench/pitr_restore.py" --sizes 64,256 --budget "$P/release/routine-budget.json" --out "$OUT/pitr.json"
}
against_the_last_release() {   # the figures above against the last release: memory as its evidence has it, times as its own files took them just now;
  # what a deploy and the timers take is compared in the upgrade test, which has that release installed (tools/bench/regress.py)
  local v; v=$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$P/pctl/pctl.py" | head -1)
  python3 -I "$P/tools/bench/regress.py" --evidence "$P/release/evidence" --version "$v" --percent 15 \
    "$OUT"/{footprint,footprint-bridge,routine,startup,deploy-latency}.json
}

# ---------------------------------------------------------------- direct HTTPS
ingress_plan() {
  local p; p=$(pctl ingress); echo "$p"
  has "$p" "Direct HTTPS: off"; has "$p" "sudo pctl ingress --apply"; has "$p" "no CDN"
  [[ -z $(ss -Htln 'sport = :443') ]]
}
ingress_apply() {
  pctl ingress --apply --ca internal
  wait_for 30 systemctl is-active -q paas-ingress.service
  systemctl show -p User,DynamicUser,AmbientCapabilities paas-ingress.service
  ufw status | seen -Eq '^443/tcp +ALLOW'; ufw status | seen -Eq '^80/tcp +ALLOW'
  [[ $(pctl --json ingress | json 'd["ready"]') == True ]]
  pctl ingress --apply --ca internal | seen -q "nothing, it was already in place"
}
https_served() {
  wait_for 60 curl -ksS -o /dev/null --max-time 30 --resolve "$APP_HOST:443:127.0.0.1" "https://$APP_HOST/"   # orders the certificate
  curl -fsS --max-time 20 --cacert "$CA" --resolve "$APP_HOST:443:127.0.0.1" "https://$APP_HOST/" | seen -q '"app"'
  local r; r=$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' --resolve "$APP_HOST:80:127.0.0.1" "http://$APP_HOST/p?q=1")
  [[ $r == "308 https://$APP_HOST/p?q=1" ]] || { echo "plain HTTP answered: $r"; return 1; }
}
https_refuses_unrouted() {
  if curl -ksS -o /dev/null --max-time 20 --resolve "nope.$DOMAIN:443:127.0.0.1" "https://nope.$DOMAIN/"; then
    echo "a name that is not routed got a certificate"; return 1
  fi
  local code; code=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$CA" --resolve "$APP_HOST:443:127.0.0.1" \
    "https://$APP_HOST/__paas/tls-ask?domain=$APP_HOST")
  [[ $code == 404 ]] || { echo "the permission endpoint answered $code from outside"; return 1; }
}
ingress_check() {
  install -m 0644 "$CA" /usr/local/share/ca-certificates/paas-ingress-test.crt; update-ca-certificates >/dev/null
  local c; c=$(pctl ingress --check); echo "$c"; grep -q "^ok  *$APP_HOST" <<<"$c"
}
https_survives_docker_restart() {
  systemctl restart docker
  for _ in $(seq 1 5); do     # the ingress and the front door do not depend on dockerd; the proxy container is live-restored
    curl -fsS -o /dev/null --max-time 10 --cacert "$CA" --resolve "$APP_HOST:443:127.0.0.1" "https://$APP_HOST/"
    sleep 1
  done
}
audit_knows() {
  local a; a=$(pctl --json audit || true); echo "$a"
  [[ $(json '[f for f in d.get("findings", []) if f.get("kind") == "exposed_socket" and (":443" in f.get("detail", "") or ":80 " in f.get("detail", "") or f.get("detail", "").endswith(":80"))]' <<<"$a") == "[]" ]]
  local g; g=$(pctl guide); echo "$g"; has "$g" "direct HTTPS on ports 80 and 443 of this server"
  pctl readiness | seen -q "ports 80 and 443 open on purpose"
}
ingress_off() {
  pctl ingress --off
  [[ -z $(ss -Htln 'sport = :443') && -z $(ss -Htln 'sport = :80') ]]
  ! ufw status | seen -Eq '^(80|443)/tcp +ALLOW' || return 1
  curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/ >/dev/null                 # the front door is untouched
  pctl ingress --apply --ca internal                                               # and on again: certificates were kept
  curl -fsS --max-time 20 --cacert "$CA" --resolve "$APP_HOST:443:127.0.0.1" "https://$APP_HOST/" >/dev/null
}

INTAKE_HOST=deploy.$DOMAIN
intake_direct() {    # CI delivery without a tunnel: only /_paas/ of its own name reaches the intake, Bridge stays private
  pctl ingress --apply --intake --intake-host "$INTAKE_HOST"
  grep -q "intake_audience = \"https://$INTAKE_HOST\"" /etc/paas/platform.toml
  wait_for 20 curl -fsS --max-time 20 --cacert "$CA" --resolve "$INTAKE_HOST:443:127.0.0.1" "https://$INTAKE_HOST/_paas/v1/health" >/dev/null
  local h; h=$(curl -fsS --max-time 20 --cacert "$CA" --resolve "$INTAKE_HOST:443:127.0.0.1" "https://$INTAKE_HOST/_paas/v1/health")
  echo "$h"; has "$h" '"ok"'
  local code; code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" --resolve "$INTAKE_HOST:443:127.0.0.1" \
       -X POST -H 'Content-Length: 0' "https://$INTAKE_HOST/_paas/v1/begin")
  echo "begin without a token: $code"; [[ $code == 401 || $code == 503 ]]           # refused (503: no app connected yet)
  ! curl -fsS --max-time 10 --cacert "$CA" --resolve "$APP_HOST:443:127.0.0.1" "https://$APP_HOST/_paas/v1/health" | seen -q '"ok"' || return 1
  pctl ingress --apply --no-intake
  ! grep -q '/_paas/' /etc/paas/ingress/caddy.json || return 1
  curl -fsS --max-time 20 --cacert "$CA" --resolve "$APP_HOST:443:127.0.0.1" "https://$APP_HOST/" >/dev/null
}

# ---------------------------------------------------------------- ready-made apps: verified copy, private launch
KUMA_HOST=kuma.$DOMAIN; GITEA_HOST=git.$DOMAIN
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Host: $1" ${3:+-H "Cookie: paas_preview=$3"} "http://127.0.0.1:8080$2"; }
catalog_list() { local c; c=$(pctl catalog); echo "$c"; has "$c" "uptime-kuma"; has "$c" "gitea"; has "$c" "not fetched"; }
catalog_fetch() {        # every part checked against its digest on the way into this server's registry
  pctl catalog fetch uptime-kuma
  [[ $(pctl --json catalog | json '[a["state"] for a in d["apps"] if a["id"] == "uptime-kuma"][0]') == ready ]]
  curl -fsS "http://$REG/v2/catalog/uptime-kuma/tags/list" | seen -q 'slim-rootless'
  pctl catalog fetch uptime-kuma | seen -q "verified"                     # again: nothing new to download
}
catalog_launch_private() {   # private until published: the edge serves it only with the pass Bridge hands out
  pctl catalog launch uptime-kuma --name kuma --host "$KUMA_HOST"
  local f=/var/lib/paas/apps/kuma/production/preview-pass
  wait_for 300 test -s "$f" || { pctl status; pctl doctor; return 1; }
  local pass; pass=$(cat "$f")
  wait_for 300 bash -c "[[ \$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: $KUMA_HOST' -H 'Cookie: paas_preview=$pass' http://127.0.0.1:8080/api/entry-page) == 200 ]]" \
    || { pctl status; docker ps -a; docker logs --tail 40 "$(docker ps -aq --filter label=paas.app=kuma | head -1)"; return 1; }
  local c; c=$(code "$KUMA_HOST" /); echo "without the pass: $c"; [[ $c == 401 ]]
  c=$(code "$KUMA_HOST" /api/entry-page "wrong-pass"); echo "with a wrong pass: $c"; [[ $c == 401 ]]
  local id; id=$(docker ps -q --filter label=paas.app=kuma | head -1)
  docker inspect -f '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.State.Health.Status}}' "$id" | tee -a /dev/stderr \
    | seen -Eq '^1000:1000 true \[ALL\] healthy$'
  ps -o user= -p "$(docker inspect -f '{{.State.Pid}}' "$id")" | seen -qv '^root$'     # remapped on the host
  local d; d=$(pctl doctor || true); echo "$d"
  if grep -q "kuma.*down" <<<"$d"; then echo "the doctor reports the app down"; return 1; fi
}
state_clone() {
  rm -rf /root/state; git clone -q /srv/git/state.git /root/state; cd /root/state
  git config user.name "Install Test"; git config user.email install-test@example.invalid
  git config gpg.format ssh; git config user.signingkey /etc/paas/keys/state-signing; git config commit.gpgsign true
}
catalog_publish() {          # removing private = true publishes it; the app's data stays
  state_clone
  sed -i '/^private = true/d' apps/kuma/paas.toml
  git commit -qam "kuma: public"; git push -q origin main
  pctl reconcile || true
  wait_for 300 bash -c "[[ \$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: $KUMA_HOST' http://127.0.0.1:8080/api/entry-page) == 200 ]]"
  docker volume ls --format '{{.Name}}' | seen -q 'kuma.*data'
}
catalog_gitea() {            # the second entry, public from the start, with its own host name in its settings
  pctl catalog fetch gitea
  pctl catalog launch gitea --name git --host "$GITEA_HOST" --public
  wait_for 300 bash -c "[[ \$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: $GITEA_HOST' http://127.0.0.1:8080/api/healthz) == 200 ]]" \
    || { pctl status; docker logs --tail 40 "$(docker ps -aq --filter label=paas.app=git | head -1)"; return 1; }
  curl -fsS -H "Host: $GITEA_HOST" http://127.0.0.1:8080/ | seen -qi "gitea"
  local id; id=$(docker ps -q --filter label=paas.app=git | head -1)
  docker exec "$id" env | seen -q "^GITEA__server__ROOT_URL=https://$GITEA_HOST/"
}
catalog_remove() {           # both away again (Git first, then the runtime): the rest of the run measures the first app alone
  state_clone
  git rm -rq apps/kuma apps/git; git commit -qm "remove the ready-made apps"; git push -q origin main
  pctl reconcile || true
  for a in kuma git; do pctl destroy "$a" production --purge-volumes --yes; done
  curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/ >/dev/null
  [[ -z $(docker ps -q --filter label=paas.app=kuma) && -z $(docker ps -q --filter label=paas.app=git) ]]
}

# ---------------------------------------------------------------- builds on a server without KVM (container opt-in)
BUILT_HOST=built.$DOMAIN
GITSRV=/srv/test-git
GIT_TEST="ssh -F /root/.ssh/config"
conf_set() { sed -i "/^$1 *=/d" /etc/paas/platform.toml; sed -i "/^\[platform\]/a $1 = $2" /etc/paas/platform.toml; }
conf_del() { sed -i "/^$1 *=/d" /etc/paas/platform.toml; }
build_ctr_not_by_itself() {   # the VM stays the default: nothing of the container mode exists before the opt-in
  local s; s=$(pctl --json build status); echo "$s"
  [[ $(json 'd["isolation"]' <<<"$s") == vm ]]
  [[ ! -e /etc/apparmor.d/paas-build ]]
  ! nft list table inet paas_buildnet >/dev/null 2>&1 || return 1
  ! docker network inspect paas-build >/dev/null 2>&1 || return 1
}
build_ctr_setup() {     # opt in; one setup: the AppArmor profile (Ubuntu withholds user namespaces), pinned BuildKit, network, firewall
  echo "apparmor_restrict_unprivileged_userns=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null)"
  conf_set build_isolation '"container"'; conf_set build_container_memory_mb 1024; conf_set build_memory_reserve_mb 256
  pctl build setup 2>&1 | seen -q "a test build pulled .* and ran a step in it"      # setup builds once: pull, then RUN
  if [[ $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null) == 1 ]]; then
    grep -E '^paas-build \(' /sys/kernel/security/apparmor/profiles                      # Ubuntu: its own profile
  else
    [[ ! -e /etc/apparmor.d/paas-build ]]                                                # Debian 12: unconfined, no profile
  fi
  nft list table inet paas_buildnet | seen -q 'iifname "paasbuild0" counter'
  [[ $(docker network inspect paas-build --format '{{index .Options "com.docker.network.bridge.name"}}') == paasbuild0 ]]
  local s; s=$(pctl --json build status); echo "$s"
  [[ $(json 'd["isolation"] + " " + str(bool(d["base"]))' <<<"$s") == "container True" ]]
  [[ $(pctl --json guide | json 'd["server_builds"]["ok"]') == True ]]
}
build_ctr_repo() {      # a private repository with a read-only deploy key, over SSH on this machine (GitHub is not needed)
  id gitsrv >/dev/null 2>&1 || useradd --system --create-home --home-dir "$GITSRV" --shell /usr/bin/git-shell gitsrv
  [[ -f /root/.ssh/test_deploy ]] || ssh-keygen -q -t ed25519 -N "" -C test-deploy -f /root/.ssh/test_deploy
  install -d -o gitsrv -g gitsrv -m 0700 "$GITSRV/.ssh"
  echo "restrict $(cat /root/.ssh/test_deploy.pub)" > "$GITSRV/.ssh/authorized_keys"
  chown gitsrv:gitsrv "$GITSRV/.ssh/authorized_keys"; chmod 600 "$GITSRV/.ssh/authorized_keys"
  rm -rf "$GITSRV/Acme"; install -d -o gitsrv -g gitsrv "$GITSRV/Acme"
  sudo -u gitsrv git init -q --bare -b main "$GITSRV/Acme/hello.git"
  install -d -m 0700 /root/.ssh
  grep -q '^Host github-test$' /root/.ssh/config 2>/dev/null || printf '%s\n' "Host github-test" "  HostName 127.0.0.1" \
    "  Port 22" "  User gitsrv" "  IdentityFile /root/.ssh/test_deploy" "  IdentitiesOnly yes" \
    "  StrictHostKeyChecking accept-new" >> /root/.ssh/config
  chmod 600 /root/.ssh/config
  rm -rf /root/hello-src; cp -r "$P/poc/testapp" /root/hello-src; cd /root/hello-src
  git init -q -b main; git config user.name "Install Test"; git config user.email install-test@example.invalid
  git add -A; git commit -q -m "hello, built here"; git remote add origin github-test:Acme/hello.git
  GIT_SSH_COMMAND=$GIT_TEST git push -q origin main
  GIT_SSH_COMMAND=$GIT_TEST git ls-remote origin | seen -q refs/heads/main
}
build_ctr_deploy() {    # as Bridge > Launch writes it: "not built yet" until this server has built the branch head
  state_clone
  mkdir -p apps/built; cp -r "$P/examples/state/apps/other/." apps/built/
  sed -i "s|__IMAGE__|$REG/built@sha256:$(printf '0%.0s' $(seq 64))|" apps/built/compose.yaml
  sed -i "s|^name = \"other\"|name = \"built\"|; s|other.poc.test|$BUILT_HOST|" apps/built/paas.toml
  printf '\n[autodeploy]\nrepo = "github-test:Acme/hello.git"\nbranch = "main"\nbuild = "server"\n' >> apps/built/paas.toml
  git add -A; git commit -q -m "built: from github-test:Acme/hello.git, built on this server"; git push -q origin main
  pctl reconcile || true
  pctl autodeploy run built || true
  wait_for 900 bash -c "curl -fsS -H 'Host: $BUILT_HOST' http://127.0.0.1:8080/ | grep -q '\"version\": \"dev\"'" \
    || { pctl build status; pctl build log built | tail -40; pctl autodeploy; journalctl -u paas-build.service --no-pager | tail -30; return 1; }
  local s; s=$(pctl --json build status); echo "$s"
  [[ $(json '[a["last"]["state"] + " " + a["last"]["isolation"] for a in d["apps"] if a["app"] == "built"][0]' <<<"$s") == "ok container" ]]
  pctl build log built | seen -q "rootless BuildKit"
  # and Bridge's own user reads both: builds were turned on after the install here, as on every new server
  [[ $(runuser -u paas-broker -- cat /var/lib/paas-build/records/built.json | json 'd[0]["state"]') == ok ]]
  runuser -u paas-broker -- sh -c 'cat /var/lib/paas-build/logs/built/*.log' | seen -q "rootless BuildKit"
  [[ -z $(docker ps -aq --filter name=^paas-build$) ]]                  # thrown away after the build
  docker volume ls -q | seen -qx paas-build-cache-built                    # the app's own cache stays
}
build_ctr_firewall() { build_probe built; }
build_probe() {  # build_probe APP: from inside a build step: the internet yes; this host, its apps, the provider's side and metadata no
  local app=$1 hello me gw appgw hip
  hello=$(docker ps -q --filter label=paas.app=hello | head -1)
  me=$(hostname -I | awk '{print $1}')
  gw=$(docker network inspect paas-build -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null | tr -d '[:space:]' || true)   # pipefail
  [[ -n $gw ]] || gw=192.0.2.2          # build VM: QEMU's gateway is this host's loopback (builder.VM_GW)
  appgw=$(docker network inspect "$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$hello" | awk '{print $1}')" \
    -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}')
  hip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$hello" | awk '{print $1}')
  ss -Htln | seen -q ':22 ' || { echo "sshd is not on port 22: the host probes would prove nothing"; return 1; }
  for x in "$me" "$appgw" "$hip"; do [[ $x =~ ^[0-9a-f.:]+$ ]] || { echo "probe address missing or odd: '$x'"; return 1; }; done
  cd /root/hello-src; git checkout -q -B probe
  printf '%s\n' "import socket, sys" \
    "bad = [('$me', 22), ('$gw', 22), ('$appgw', 22), ('$gw', 5000), ('$gw', 7070), ('10.0.2.2', 22), ('10.0.2.2', 5000), ('10.0.2.2', 7070), ('$hip', 8080), ('169.254.169.254', 80)]" \
    "leaks = []" \
    "for h, p in bad:" \
    "    try:" \
    "        socket.create_connection((h, p), timeout=3).close()" \
    "        leaks.append(f'{h}:{p}')" \
    "    except OSError as e:" \
    "        print(f'blocked {h}:{p} ({type(e).__name__})')" \
    "try:" \
    "    socket.create_connection(('pypi.org', 443), timeout=15).close()" \
    "    print('internet: pypi.org:443 reached')" \
    "except OSError as e:" \
    "    leaks.append(f'no internet ({e})')" \
    "print('LEAKS', leaks)" \
    "sys.exit(1 if leaks else 0)" > probe.py
  printf '%s\n' "FROM docker.io/library/python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89" \
    "COPY probe.py /probe.py" "RUN python /probe.py" > Dockerfile
  git add -A; git commit -q -m probe; GIT_SSH_COMMAND=$GIT_TEST git push -q -f origin probe
  local rc=0; pctl build run "$app" --ref probe || rc=$?
  pctl build log "$app" | grep -E "blocked|internet|LEAKS" || true
  git checkout -q main
  return $rc
}
build_ctr_off() {       # switched off again: nothing of the container mode stays behind
  state_clone; git rm -rq apps/built; git commit -qm "remove built"; git push -q origin main
  pctl reconcile || true; pctl destroy built production --purge-volumes --yes
  conf_del build_isolation; conf_del build_container_memory_mb; conf_del build_memory_reserve_mb
  local out; out=$(pctl build setup 2>&1 || true); echo "$out"    # no QEMU here: it says so after removing the container mode
  has "$out" "container builds off"
  [[ ! -e /etc/apparmor.d/paas-build ]]
  ! grep -qE '^paas-build \(' /sys/kernel/security/apparmor/profiles || return 1
  ! nft list table inet paas_buildnet >/dev/null 2>&1 || return 1
  ! docker network inspect paas-build >/dev/null 2>&1 || return 1
  [[ -z $(docker volume ls -q --filter name=paas-build-cache-) ]]
  curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/ >/dev/null
}

# ---------------------------------------------------------------- builds in the throwaway VM (the default; nested KVM)
VMBUILT_HOST=vmbuilt.$DOMAIN
build_vm_setup() {      # what `pctl build setup` does on a server with KVM: a verified Ubuntu base, prepared once
  [[ -e /dev/kvm ]] || { echo "no /dev/kvm in this VM: the host gives it no nested virtualization"; return 1; }
  . /etc/os-release
  local keyring=ubuntu-cloudimage-keyring; [[ $ID == debian ]] && keyring=ubuntu-keyring
  local vm=qemu-system-x86; [[ $(dpkg --print-architecture) == arm64 ]] && vm="qemu-system-arm qemu-efi-aarch64"
  # shellcheck disable=SC2086  # two packages on ARM64
  apt-get install -y -qq --no-install-recommends $vm qemu-utils cloud-image-utils gpgv "$keyring" >/dev/null
  conf_set build_vm_memory_mb 1536; conf_set build_vm_cpus 2; conf_set build_memory_reserve_mb 256
  conf_set build_cache_gb 8; conf_set build_cache_keep_gb 4
  pctl build setup 2>&1 | tail -n 30
  local s; s=$(pctl --json build status); echo "$s"
  [[ $(json 'd["isolation"] + " " + str(bool(d["base"]))' <<<"$s") == "vm True" ]]
}
build_vm_deploy() {     # the same push as above, built inside the VM this time, then deployed
  state_clone
  mkdir -p apps/vmbuilt; cp -r "$P/examples/state/apps/other/." apps/vmbuilt/
  sed -i "s|__IMAGE__|$REG/vmbuilt@sha256:$(printf '0%.0s' $(seq 64))|" apps/vmbuilt/compose.yaml
  sed -i "s|^name = \"other\"|name = \"vmbuilt\"|; s|other.poc.test|$VMBUILT_HOST|" apps/vmbuilt/paas.toml
  printf '\n[autodeploy]\nrepo = "github-test:Acme/hello.git"\nbranch = "main"\nbuild = "server"\n' >> apps/vmbuilt/paas.toml
  git add -A; git commit -q -m "vmbuilt: built in the build VM"; git push -q origin main
  pctl reconcile || true
  pctl autodeploy run vmbuilt || true
  wait_for 1500 bash -c "curl -fsS -H 'Host: $VMBUILT_HOST' http://127.0.0.1:8080/ | grep -q '\"version\": \"dev\"'" \
    || { pctl build status; pctl build log vmbuilt | tail -40; pctl autodeploy; journalctl -u paas-build.service --no-pager | tail -30; return 1; }
  local s; s=$(pctl --json build status); echo "$s"
  [[ $(json '[a["last"]["state"] + " " + a["last"]["isolation"] for a in d["apps"] if a["app"] == "vmbuilt"][0]' <<<"$s") == "ok vm" ]]
  json '[(a["app"], a["last"].get("seconds"), a["last"].get("finished")) for a in d["apps"] if a["app"] == "vmbuilt"]' <<<"$s"
}
build_vm_firewall() { build_probe vmbuilt; }
build_vm_off() {        # the app goes; the VM base stays for the next build, as on a real server
  state_clone; git rm -rq apps/vmbuilt; git commit -qm "remove vmbuilt"; git push -q origin main
  pctl reconcile || true; pctl destroy vmbuilt production --purge-volumes --yes
  ! systemctl is-active -q paas-build-vm 2>/dev/null || return 1      # nothing left running between builds
  curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/ >/dev/null
}

# ---------------------------------------------------------------- upgrades from signed releases
REL=/root/rel
release_repo() {    # this tree as a repository: signed releases v0.12.0 < v0.12.1 < v0.12.3, and v0.12.2 by a stranger
  rm -rf "$REL" /root/release-key* /root/stranger-key*; cp -a "$P" "$REL"; cd "$REL"; rm -rf .git
  ssh-keygen -q -t ed25519 -N '' -C release -f /root/release-key
  ssh-keygen -q -t ed25519 -N '' -C stranger -f /root/stranger-key
  { grep '^#' release-signers; echo "release@install-test $(cut -d' ' -f1,2 /root/release-key.pub)"; } > release-signers.new
  mv release-signers.new release-signers
  git init -q -b main; git config user.name "Release Test"; git config user.email release@install-test.invalid
  git config gpg.format ssh
  rel() {   # rel VERSION KEY
    sed -i "s/^VERSION = \"[^\"]*\"/VERSION = \"$1\"/" pctl/pctl.py
    git add -A; git commit -q -m "release $1"
    git -c user.signingkey="$2" tag -s "v$1" -m "release $1"
  }
  rel 0.12.0 /root/release-key; rel 0.12.1 /root/release-key; rel 0.12.2 /root/stranger-key; rel 0.12.3 /root/release-key
  echo "x $(cut -d' ' -f1,2 /root/release-key.pub)" > /root/release-check
  git -c gpg.ssh.allowedSignersFile=/root/release-check verify-tag v0.12.1
  if git -c gpg.ssh.allowedSignersFile=/root/release-check verify-tag v0.12.2 2>/dev/null; then echo "the stranger's tag verified"; return 1; fi
  git checkout -q v0.12.0
}
installed() { pctl --json version | json "d['version'] + ' ' + str((d.get('installed') or {}).get('release'))"; }
install_from_checkout() {      # installing from a checkout trusts its release keys and records where it came from
  rm -f /etc/paas/release_signers
  cd "$REL"; local out; git checkout -q --detach v0.12.3; git commit -q --allow-empty -m "no release"
  if out=$(./install.sh --yes 2>&1); then echo "$out"; echo "another version was installed over this one without a word"; return 1; fi
  echo "$out"; grep -q "sudo ./install.sh --upgrade --to" <<<"$out"      # an untagged tree over another version (UPG-14)
  git checkout -q v0.12.0; ./install.sh --repair --yes
  grep -q "^release@install-test ssh-ed25519 " /etc/paas/release_signers
  [[ $(installed) == "0.12.0 v0.12.0" ]] || { installed; return 1; }
  pctl version | seen -q "installed from v0.12.0"
}
upgrade_refuses_a_stranger() {
  cd "$REL"; local out
  if out=$(./install.sh --upgrade --to v0.12.2 --yes 2>&1); then echo "$out"; echo "a tag signed by an unknown key was installed"; return 1; fi
  echo "$out"; grep -q "does not verify" <<<"$out"
  [[ $(installed) == "0.12.0 v0.12.0" && $(git describe --tags --exact-match HEAD) == v0.12.0 ]]
}
upgrade_refuses_without_keys() {
  cd "$REL"; mv /etc/paas/release_signers /root/signers.saved; local out rc=0
  out=$(./install.sh --upgrade --to v0.12.1 --yes 2>&1) || rc=$?
  mv /root/signers.saved /etc/paas/release_signers
  echo "$out"; [[ $rc != 0 ]] && grep -q "no release keys are trusted" <<<"$out"
}
upgrade_signed() {
  cd "$REL"; git checkout -q v0.12.1; ./install.sh --yes      # what get.sh runs: a tagged release over an older one is an upgrade
  [[ $(installed) == "0.12.1 v0.12.1" ]] || { installed; return 1; }
  curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/ >/dev/null
  grep -q '"upgrade.succeeded"' /var/lib/paas/events.jsonl
  ls /var/lib/paas-upgrades/*.etc-paas.tgz
  [[ $(stat -c '%a %U' /var/lib/paas-upgrades) == '700 root' ]]   # beside the state tree, root's only (R9-4)
}
upgrade_rolls_back() {
  cd "$REL"; local rc=0
  PAAS_UPGRADE_FAULT=health ./install.sh --upgrade --to v0.12.3 --yes || rc=$?
  [[ $rc == 1 ]] || { echo "exit $rc, expected 1 (went back)"; return 1; }
  [[ $(installed) == "0.12.1 v0.12.1" && $(git describe --tags --exact-match HEAD) == v0.12.1 ]] || { installed; return 1; }
  curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/ >/dev/null
  grep -q '"upgrade.rolled_back"' /var/lib/paas/events.jsonl
}
upgrade_to_newest() {
  cd "$REL"; ./install.sh --upgrade --yes
  [[ $(installed) == "0.12.3 v0.12.3" ]] || { installed; return 1; }
  ./install.sh --upgrade --yes | seen -q "Already at v0.12.3"
  curl -fsS --max-time 20 --cacert "$CA" --resolve "$APP_HOST:443:127.0.0.1" "https://$APP_HOST/" >/dev/null   # direct HTTPS kept
}

checkpoint_whole() {     # what docs/runbooks/patching.md goes back with: the installed release's own scripts, from any directory
  local h=/usr/local/lib/patuvra/current/host b; cd /
  "$h/maintenance.sh" status
  b=$("$h/checkpoint.sh" install-test); du -sm "$b"
  "$h/checkpoint.sh" list | seen -q install-test
  [[ $(awk -F'\t' '$1=="docker-ce" {print $2}' "$b/packages.txt") == "$(dpkg-query -W -f '${Version}' docker-ce)" ]]
  (cd "$b" && sha256sum --quiet -c SHA256SUMS)
  tar -tzf "$b/control-plane.tar.gz" | seen -qE 'lib/patuvra/current$'
  [[ $(stat -c %a "$b") == 700 && $(du -sm "$b" | cut -f1) -le 20 ]]
}

# ---------------------------------------------------------------- notifications and alerts
HOOK=/root/hook; HOOK_PORT=47380
receiver() {   # a webhook receiver on this machine: every POST body becomes one line of $HOOK/got
  rm -rf "$HOOK"; mkdir -p "$HOOK"
  cat >"$HOOK/srv.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        with open(sys.argv[2], "a") as f:
            f.write(body.replace("\n", " ") + "\n")
        self.send_response(200); self.end_headers()
    def do_GET(self):
        with open(sys.argv[2], "a") as f:
            f.write("called " + self.path + "\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
  receiver_on
}
receiver_on() {
  setsid python3 -I "$HOOK/srv.py" "$HOOK_PORT" "$HOOK/got" >/dev/null 2>&1 < /dev/null &
  echo $! >"$HOOK/pid"; touch "$HOOK/got"
  wait_for 10 bash -c "ss -Htln 'sport = :$HOOK_PORT' | grep -q ."
}
got() { wait_for 20 grep -q -- "$1" "$HOOK/got" || { echo "receiver got:"; cat "$HOOK/got"; return 1; }; }
notify_test() {
  receiver
  pctl notify --set "http://127.0.0.1:$HOOK_PORT/paas-install-test"
  pctl notify | seen -q "127.0.0.1"
  pctl notify --test
  got '"event": "notify.test"'
}
edge() { grep -E '^proxy_container *=' /etc/paas/platform.toml | sed -E 's/.*= *"(.*)"/\1/' || true; }
alert_on_a_serious_finding() {     # the hourly audit tells the owner once, and again when it is over
  local c; c=$(edge); c=${c:-paas-edge-caddy-1}
  # the watchdog would start the proxy again before the audit looks (0.26.0 gate round 5: in the same second)
  trap 'systemctl start paas-watchdog.timer' EXIT; systemctl stop paas-watchdog.timer
  for _ in $(seq 120); do [[ $(systemctl show -p ActiveState --value paas-watchdog.service) == activating ]] || break; sleep 1; done
  docker stop "$c" >/dev/null
  pctl audit >"$HOOK/audit.out" 2>&1 || true
  pctl edge up >/dev/null                                                          # the doctor's own next step
  # what the audit said and what the alert record holds, when nothing came (0.24.0 gate round 1, Ubuntu only)
  got '"event": "doctor.finding"' || { grep -v '^ *[{}\[]' "$HOOK/audit.out" | grep -i "warn\|error" | tail -5
    echo "alerts.json: $(head -c 600 /var/lib/paas/alerts.json 2>/dev/null)"; return 1; }
  got 'Edge proxy is down'
  pctl audit >/dev/null || true                                                    # once, not every hour
  [[ $(grep '"event": "doctor.finding"' "$HOOK/got" | grep -c 'Edge proxy is down') == 1 ]] || { cat "$HOOK/got"; return 1; }
  wait_for 30 curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/
  pctl audit >/dev/null || true
  got '"event": "doctor.resolved"'
}
notify_late() {      # the address is away while the server has something to say: it waits, and comes once the address answers
  kill "$(cat "$HOOK/pid")"; wait_for 10 bash -c "! ss -Htln 'sport = :$HOOK_PORT' | grep -q ."
  local c; c=$(edge); c=${c:-paas-edge-caddy-1}
  trap 'systemctl start paas-watchdog.timer' EXIT; systemctl stop paas-watchdog.timer
  for _ in $(seq 120); do [[ $(systemctl show -p ActiveState --value paas-watchdog.service) == activating ]] || break; sleep 1; done
  docker stop "$c" >/dev/null; pctl audit >/dev/null 2>&1 || true; pctl edge up >/dev/null
  pctl notify | seen -q "NOT ARRIVING since"
  ! grep -q '"late": true' "$HOOK/got" || return 1
  receiver_on; sleep 50; systemctl start paas-watchdog.service                      # the next pass but one
  got '"late": true'; grep '"late": true' "$HOOK/got" | seen -q 'Edge proxy is down'
  ! pctl notify | seen -q "NOT ARRIVING" || return 1
  pctl notify --alive "http://127.0.0.1:$HOOK_PORT/still-here" | seen -q "every 5 minutes"; got 'called /still-here'
  pctl notify --alive off
  wait_for 30 curl -fsS -H "Host: $APP_HOST" http://127.0.0.1:8080/; pctl audit >/dev/null || true
}
notify_bridge() {    # an address connected in Bridge (Integrations > Notifications) is used when platform.toml has none
  pctl notify --off
  echo "{\"url\": \"http://127.0.0.1:$HOOK_PORT/from-bridge\"}" | pctl integrations connect notify | seen -q '"saved": true'
  pctl notify | seen -qi "bridge"
  [[ $(grep -c '"event": "notify.test"' "$HOOK/got") -ge 2 ]] || { cat "$HOOK/got"; return 1; }    # the check sent one
  pctl integrations disconnect notify
  pctl notify | seen -qi "off\|not set\|nowhere"
}
notify_off() {
  pctl notify --off
  ! grep -q '^notify_url *= *"http' /etc/paas/platform.toml || return 1
  kill "$(cat "$HOOK/pid")" 2>/dev/null || true
}

registry_kept() {    # this server's own (pctl setup): up to 0.26 nothing brought it back, and nothing said so (R14-217)
  local c=paas-registry held; held=$(curl -fsS "http://$REG/v2/_catalog"); [[ $held == *testapp* ]]
  trap 'systemctl start paas-watchdog.timer' EXIT; systemctl stop paas-watchdog.timer
  for _ in $(seq 120); do [[ $(systemctl show -p ActiveState --value paas-watchdog.service) == activating ]] || break; sleep 1; done
  back() {   # with every image, and the next pass has nothing to do
    wait_for 20 curl -fsS -m 5 -o /dev/null "http://$REG/v2/"; [[ $(curl -fsS "http://$REG/v2/_catalog") == "$held" ]]
    local did; did=$(pctl watchdog); [[ $did != *registry:* ]] || { echo "$did"; return 1; }
  }
  docker stop -t 5 $c >/dev/null; pctl watchdog | seen -q "$c: it did not run"; back
  docker rm -f $c >/dev/null; pctl watchdog | seen -q "$c: its container was gone"; back
  docker pause $c >/dev/null; pctl watchdog >/dev/null; pctl watchdog | seen -q "$c: it runs and does not answer"; back
  # another program has the port while it starts: Docker 29.1 forgets its network then, and each start after that one goes well with nothing listening (R15-117). 29.10 keeps it
  docker stop -t 5 $c >/dev/null; python3 -I -c 'import socket, time; s = socket.create_server(("127.0.0.1", 5000)); time.sleep(60)' & local other=$!
  wait_for 10 bash -c "exec 3<>/dev/tcp/${REG/://}"; if docker start $c 2>/dev/null; then echo "it started beside another program on $REG"; return 1; fi
  kill $other; wait $other || true; docker start $c >/dev/null
  [[ $(docker inspect -f '{{len .NetworkSettings.Networks}}' $c) != 0 ]] || pctl watchdog | seen -q "$c: Docker had forgotten its network"; back
  docker network disconnect bridge $c; pctl watchdog | seen -q "$c: Docker had forgotten its network"; back          # and one without a network on any Docker
  regfence=$(pctl audit 2>&1 || true); [[ $regfence != *registry_open* ]] || { echo "$regfence"; return 1; }
}

by_hand() {    # what people do with Docker's own commands before some work on a server, or because its disk is full: one pass makes it all again
  trap realistic_resume EXIT; realistic_pause
  pctl service create postgres byhand | seen -q '"byhand"'
  db() { docker exec paas-svc-byhand psql -U postgres -Atc "$1"; }
  db "create table kept as select generate_series(1, 1000) as n" >/dev/null; db checkpoint >/dev/null
  stay() { docker ps -q | xargs -r docker inspect -f '{{if ne .HostConfig.RestartPolicy.Name "no"}}{{.Name}}{{end}}' 2>/dev/null | sed '/^$/d' | sort; }   # a job's ends by itself
  as_before() { [[ $(stay || true) == "$was" && -z $(docker ps -q --filter health=starting; docker ps -q --filter health=unhealthy) ]]; }
  local round was; was=$(stay || true); has "$was" paas-registry; has "$was" caddy; has "$was" "-production-"; has "$was" paas-svc-byhand
  for round in containers networks; do      # Docker starts a container only on the network it was made with, and a prune takes that of a stopped one
    docker stop -t 10 $(docker ps -q) >/dev/null
    if [[ $round == containers ]]; then
      docker container prune -f
      docker images -a --format '{{.Repository}} {{.ID}}' | awk -v r="$REG/" 'index($1, r) == 1 { print $2 }' | sort -u | xargs -r docker rmi -f      # in the registry only
      [[ -z $(docker ps -aq) ]]
    fi
    docker network prune -f
    pctl watchdog
    wait_for 90 as_before || { echo "$round, before: $was"; docker ps -a; return 1; }
    [[ $(db "select count(*) from kept") == 1000 ]]
  done
  # one that is stopped keeps its address, and starts again after a new one was made meanwhile
  docker stop -t 10 paas-svc-byhand >/dev/null; docker network prune -f
  pctl service create valkey beside >/dev/null
  pctl service start byhand >/dev/null; [[ $(db "select count(*) from kept") == 1000 ]]
  [[ $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' paas-svc-byhand paas-svc-beside | sort -u | wc -l) == 2 ]]
  for round in byhand beside; do
    pctl service delete "$round" --confirm "$round" >/dev/null; docker volume rm "paas-svc-$round-data"; rm -r "/etc/paas/services/$round"
  done
}

out_of_its_network() {    # healthy from the inside, and 502 for everybody: until 0.27 only a visitor could tell
  trap realistic_resume EXIT; realistic_pause
  local app=${OUT_APP:-hello} host=${OUT_HOST:-$APP_HOST} b c net was
  code_is() { [[ $(curl -s -o /dev/null -w '%{http_code}' -m 10 -H "Host: $host" http://127.0.0.1:8080/) == "$1" ]]; }
  out_of_reach() { ! code_is 200; }
  net=paas.$app.production; c=$(docker ps --filter "label=paas.app=$app" --filter label=paas.env=production --format '{{.Names}}' | head -n 1)
  was=$(docker inspect -f '{{.State.StartedAt}}' "$c"); code_is 200
  docker network disconnect "$net" "$c"; wait_for 30 out_of_reach
  pctl watchdog | seen -q "back in its network $net"; wait_for 20 code_is 200
  [[ $(docker inspect -f '{{.State.StartedAt}}' "$c") == "$was" ]]      # nothing was restarted for that
  # Docker started without its own list of networks while containers run: it makes none, and nothing can be started, found or reached
  systemctl stop docker.socket docker.service
  rm -f /var/lib/docker/network/files/local-kv.db /var/lib/docker/*/network/files/local-kv.db; systemctl start docker.service
  if [[ -z $(docker network ls -q) ]]; then
    pctl watchdog || true                                               # one look is not enough to stop every container
    pctl watchdog; pctl events -n 100 | seen -q host.docker_networks_lost
  else echo "this Docker made its own networks again"; pctl watchdog; fi
  wait_for 60 code_is 200; [[ -n $(docker network ls -q) ]]
  for b in $(iptables -t raw -S | grep -oE 'br-[0-9a-f]{12}' | sort -u); do [[ -e /sys/class/net/$b ]]; done      # no rule of the old ones is left
}

firewall_taken() {    # another program's set of rules, loaded over Docker's: Docker writes its own only when it starts (R14-244)
  trap realistic_resume EXIT; realistic_pause
  local app=${OUT_APP:-hello} host=${OUT_HOST:-$APP_HOST} c out was
  code_is() { [[ $(curl -s -o /dev/null -w '%{http_code}' -m 10 -H "Host: $host" http://127.0.0.1:8080/) == "$1" ]]; }
  docker_has() { iptables -S FORWARD | seen -q -- ' -j DOCKER-USER$' && iptables -t nat -S PREROUTING | seen -q -- ' -j DOCKER$'; }
  c=$(docker ps --filter "label=paas.app=$app" --filter label=paas.env=production --format '{{.Names}}' | head -n 1)
  was=$(docker inspect -f '{{.State.StartedAt}}' "$c"); code_is 200; docker_has
  local how; for how in "iptables -F FORWARD" "nft flush ruleset"; do                # `nft flush ruleset`: the first line of Debian's /etc/nftables.conf
    $how; ! docker_has || return 1
    pctl watchdog | seen -q "Docker's own rules are gone from this server's firewall"; ! docker_has || return 1     # one look: they may be put back
    pctl watchdog | seen -q "Docker was started again and wrote them"; docker_has; wait_for 20 code_is 200
  done
  [[ $(docker inspect -f '{{.State.StartedAt}}' "$c") == "$was" ]]                    # the containers went on
  pctl events -n 100 | seen -q host.docker_rules_lost
  out=$(pctl audit 2>&1 || true); [[ $out != *registry_open* ]] || { echo "$out"; return 1; }        # the platform's own table came back too
  ! grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf || ufw reload      # its rules went too, and `ufw status` says "inactive" of that
}

no_way_out() {    # a guide for hardened servers, made to count on one that runs: apps reach nothing outside, and every check is green (R14-325)
  trap 'rm -f /etc/sysctl.d/99-a-guide.conf; docker network rm a-guide >/dev/null 2>&1 || true; realistic_resume' EXIT; realistic_pause
  local app=${OUT_APP:-hello} k=/proc/sys/net/ipv4 pid b out
  pid=$(docker inspect -f '{{.State.Pid}}' "$(docker ps --filter "label=paas.app=$app" --filter label=paas.env=production --format '{{.Names}}' | head -n 1)")
  outside() { nsenter -t "$pid" -n timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443'; }
  outside
  printf 'net.ipv4.ip_forward = 0\nnet.ipv4.conf.default.forwarding = 0\n' > /etc/sysctl.d/99-a-guide.conf; sysctl --system >/dev/null
  ! outside || return 1
  systemctl start paas-watchdog.service; outside                                      # its own unit: in the sandbox of the others these files are read-only
  pctl events -n 100 | seen -q host.forwarding_off
  out=$(pctl doctor || true); [[ $out == *"/etc/sysctl.d/99-a-guide.conf switches net.ipv4.ip_forward off"* ]] || { echo "$out"; return 1; }
  # the first switch on, and the one for new networks off: Docker finds nothing to do, also when it starts
  echo 0 > $k/conf/default/forwarding; docker network create a-guide >/dev/null
  b=br-$(docker network inspect -f '{{.Id}}' a-guide | cut -c1-12); [[ $(<$k/conf/$b/forwarding) == 0 ]]
  systemctl start paas-watchdog.service; [[ $(<$k/conf/$b/forwarding)$(<$k/conf/default/forwarding) == 11 ]]
  no_user_range
}

no_user_range() {    # `user.max_user_namespaces = 0`: Docker's words for it are "No space left on device" (R14-327)
  if systemd-detect-virt -cq; then echo "in a container: this switch is the whole machine's, and stays"; return; fi
  local n=/proc/sys/user/max_user_namespaces was out said; was=$(<$n); echo 0 > $n
  out=$(docker run --rm --entrypoint true "$(docker inspect -f '{{.Image}}' "$(docker ps -q --filter label=paas.app | head -n 1)")" 2>&1) && said=started || said=refused
  local found; found=$(pctl doctor || true); echo "$was" > $n; echo "$out"
  [[ $out == *"user namespace: "[Nn]"o space left on device"* ]] || echo "NOTE: Docker says it in other words now (pctl/diagnose.py, no_user_range)"
  [[ $said == refused && $found == *"This server lets no container start"* ]] || { echo "$found"; return 1; }
}

nobody_gets_through() {    # somebody's own table that drops what is forwarded: each health check asks from the inside, and is green (R14-244)
  trap 'nft delete table inet mine 2>/dev/null || true; realistic_resume' EXIT; realistic_pause
  local app=${OUT_APP:-hello} host=${OUT_HOST:-$APP_HOST} out
  code_is() { [[ $(curl -s -o /dev/null -w '%{http_code}' -m 10 -H "Host: $host" http://127.0.0.1:8080/) == "$1" ]]; }
  out_of_reach() { ! code_is 200; }
  look() { sed -i 's/"at": [0-9.]*/"at": 0/' /var/lib/paas/reach.json; pctl watchdog; }              # it looks once a minute
  well() { [[ -n $(docker ps -q --filter "label=paas.app=$app" --filter label=paas.env=production --filter health=healthy) ]]; }
  wait_for 60 well; pctl watchdog >/dev/null; code_is 200      # "starting" for a while after Docker was started again, and of such an app nothing is said
  nft add table inet mine; nft add chain inet mine forward '{ type filter hook forward priority 0; policy drop; }'
  wait_for 10 out_of_reach
  look; look; look | seen -q "$app/production: its containers run, and what the proxy sends to them does not arrive"
  pctl events -n 100 | seen -q app.unreached
  pctl status | seen -q "nobody gets through to it"
  out=$(pctl doctor || true); has "$out" "Nobody gets through"
  # the same chain as docs/runbooks/troubleshooting.md writes it
  nft add rule inet mine forward ct state established,related accept
  nft add rule inet mine forward iifname '{ "br-*", "docker0" }' accept; nft add rule inet mine forward oifname '{ "br-*", "docker0" }' accept
  wait_for 20 code_is 200; look >/dev/null; pctl events -n 100 | seen -q app.reached
  out=$(pctl status); [[ $out != *"nobody gets through to it"* ]] || { echo "$out"; return 1; }
}

started_again() {    # `pctl restart`: the release that serves, in new containers (R14-242)
  local app=${OUT_APP:-hello} host=${OUT_HOST:-$APP_HOST} was now rel
  mine() { docker ps -q --filter "label=paas.app=$app" --filter label=paas.env=production | sort | xargs; }
  serves() { curl -fsS -m 10 -o /dev/null -D - -H "Host: $host" http://127.0.0.1:8080/ | tr -d '\r' | awk 'tolower($1) == "x-paas-release:" { print $2 }'; }
  was=$(mine); rel=$(serves); [[ -n $was && -n $rel ]]
  pctl restart "$app" production | seen -q "was started again and is healthy"
  now=$(mine); [[ -n $now && $now != "$was" && $(serves) == "$rel" ]]
  pctl events -n 20 | seen -q app.restarted
  ! pctl restart "$app" nowhere || return 1
}

# ---------------------------------------------------------------- the Docker guard on a real host (0.19)
guard_check_clean() {   # nothing the platform itself runs is refused by the guard (0.18.0 refused Supabase stacks)
  local out rc=0; out=$(pctl docker-guard check 2>&1) || rc=$?; echo "$out"; [[ $rc == 0 ]]
}
# ---------------------------------------------------------------- the realistic tests on this installed host
# Every test tests/realistic/manifest.json places on the host, each its own step, against this host's systemd,
# journald, cgroup v2 and dockerd (userns-remap). Results go to $OUT/realistic.jsonl, which the gate seals.
# Each test runs a platform of its own (a scratch state tree) beside this host's, and labels its containers as the
# platform labels its own: this host's watchdog (every 30 s) and reconcile removed them mid-test as belonging to no
# release of theirs (gc: release gate 0.23.0 r1, jobs_e2e and replicas_e2e). The host's timers are paused for these
# steps, as the acceptance run pauses them, and started again after them.
realistic_needs() { cd "$P"; python3 -I tests/realistic/run_gate.py --needs host; }
timers_held() {      # the timers named are stopped; a run already going finishes first ("activating": is-active says no of it)
  (( $# == 0 )) || systemctl stop "$@"
  for _ in $(seq 120); do
    [[ $(systemctl show -p ActiveState --value paas-reconcile.service paas-watchdog.service paas-metrics.service paas-backup.service \
      paas-audit.service paas-jobs.service paas-image-gc.service paas-proof.service) == *activating* ]] || break
    sleep 1
  done
}
realistic_pause() {
  local t; t=$(systemctl list-units 'paas-*.timer' --state=active --plain --no-legend | awk '{print $1}' | xargs)
  echo "$t" > "$OUT/realistic-paused-timers"
  timers_held $t
  echo "timers paused: ${t:-none}"
}
realistic_one() {
  local t; t=$(systemctl list-units 'paas-*.timer' --state=active --plain --no-legend | awk '{print $1}' | xargs)
  [[ -z $t ]] || { echo "NOTE: the test before left timers running, they are held again: $t"; timers_held $t; }
  cd "$P"; python3 -I tests/realistic/run_gate.py --one "$1" --out "$OUT" </dev/null
}
realistic_resume() {
  local t; t=$(cat "$OUT/realistic-paused-timers" 2>/dev/null || true)
  [[ -z $t ]] || systemctl start $t
  echo "timers started again: ${t:-none}"
}
mapfile -t REALISTIC < <(cd "$P" && python3 -I tests/realistic/run_gate.py --list host)

# ---------------------------------------------------------------- the unit tests on a real host, then removal
unit_tests() {
  cd "$P"; local out rc=0        # all of the output first: under set -e a failing run must still show why
  # the reference implementations some tests compare with: test-only, on this throw-away guest
  python3 -c 'import cryptography, prometheus_client' 2>/dev/null \
    || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-cryptography python3-prometheus-client >/dev/null
  # what the standby copies with (`pctl standby` asks for it on a server that has one): Debian's image comes without
  command -v rsync >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq rsync >/dev/null
  # a PostgreSQL to dump and restore with. The package starts a server of its own, which this host was not asked for.
  [[ -n $(ls -d /usr/lib/postgresql/*/bin/initdb 2>/dev/null) ]] || {
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql >/dev/null
    systemctl disable -q --now postgresql
  }
  # a skip or a text-only test that is not on the list fails it (TST-08, TST-10): what "OK" stands for is counted
  out=$(PAAS_CRYPTO_DIFFERENTIAL=1 PAAS_TEST_CADDY=/usr/local/lib/paas/caddy python3 tools/unittest_clean.py --env guest --jobs "$(nproc)" 2>&1) || rc=$?
  grep -E '^(FAIL|ERROR|---- .*: exit)' <<<"$out" || true
  [[ $rc == 0 ]] || awk '/^=+$/ {p = 1} /^Ran [0-9]+ test/ {p = 0} p' <<<"$out" | head -n 400       # why: the last lines are another module's
  tail -n 60 <<<"$out"
  [[ $rc == 0 ]] && grep -qE '^[0-9]+ tests ran, ' <<<"$out"
}
doctor_quiet() {      # a new single-host install has open medium items (no backup yet, key on the host); nothing high
  pctl status; local d; d=$(pctl doctor || true); echo "$d"
  if grep -qE '^\[(high|critical)\]' <<<"$d"; then echo "doctor reports:"; grep -E '^\[(high|critical)\]' <<<"$d"; return 1; fi
}
uninstall() {      # with somebody else's Compose project on the host: it keeps running, everything of the platform goes
  cd "$P"; local o=/tmp/other-stack
  mkdir -p "$o"; printf 'services:\n  web:\n    image: %s\n    command: ["sleep", "infinity"]\n    entrypoint: []\n' \
    "$(docker inspect -f '{{.Config.Image}}' paas-edge-caddy-1)" > "$o/compose.yaml"
  docker compose -p other-stack -f "$o/compose.yaml" up -d >/dev/null 2>&1
  if host/uninstall.sh </dev/null; then echo "it did not ask"; return 1; fi
  systemctl is-active -q paas-edge.socket || { echo "it changed something before it was confirmed"; return 1; }
  host/uninstall.sh --yes
  [[ $(docker ps --format '{{.Names}}') == other-stack-web-1 ]] || { echo "running after it:"; docker ps; return 1; }
  [[ ! -e /usr/local/sbin/pctl && ! -e /etc/sudoers.d/patuvra && -d /var/lib/paas && -f /etc/paas/keys/host.agekey ]]
  [[ -z $(ls -d /etc/systemd/system/paas-* 2>/dev/null) && -z $(systemctl list-units --no-legend 'paas-*' --state=active) ]]
  ! ss -tlnH | seen -Eq '127\.0\.0\.1:(7070|8080)' || return 1
  ! ufw status | seen -Eq '^(80|443)/tcp +ALLOW' || return 1
}
reinstall() {      # the data that stayed is used: the same installer, then boot starts the services and the apps again
  cd "$P"; ./install.sh --yes; pctl setup --apply; systemctl start paas-boot
  pctl --json status | python3 -c 'import json, sys
apps = json.load(sys.stdin)["apps"]; bad = [a["app"] for a in apps if not a["containers"] or any(c["state"] != "running" for c in a["containers"])]
print(len(apps), "app environment(s), not running:", bad); sys.exit(1 if bad or not apps else 0)'
}
purge() {
  cd "$P"; if host/uninstall.sh --purge-data --yes </dev/null; then echo "it deleted the data without the host's name"; return 1; fi
  host/uninstall.sh --purge-data --confirm "$(hostname)"
  [[ $(docker ps --format '{{.Names}}') == other-stack-web-1 ]] || { docker ps; return 1; }     # Docker stays for the other stack
  [[ ! -e /etc/paas && ! -e /var/lib/paas && -z $(ls -d /var/lib/paas-* 2>/dev/null) ]]
  ! docker volume ls -q | seen -E '^(paas|patuvra|poc-registry)' || return 1
}
trial() {      # a server with nothing of the platform on it: one command, no domain, then a page over HTTPS (CMP-4)
  mv /srv/git "/srv/git.before-trial-$$" 2>/dev/null || true
  cd "$P"; local t0 url out; t0=$(date +%s)
  out=$(./install.sh --trial --yes); echo "$out"
  url=$(grep -oE 'https://welcome\.[a-z0-9.-]+/' <<<"$out" | head -1); [[ -n $url ]]
  echo "measured: $(($(date +%s) - t0)) s from the command to the first app served"
  local host=${url#https://}; host=${host%/}
  curl -fsS --cacert "$CA" --resolve "$host:443:127.0.0.1" "$url" | seen -q 'Your server serves this page'
  { pctl doctor || true; } | seen -q 'on trial'; pctl guide | seen -q 'a domain of its own'
}
trial_ends() {      # every name moves in one signed commit, once DNS leads here
  cd "$P"; local ip; ip=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  if pctl setup --domain "$DOMAIN" --apply; then echo "it went ahead without DNS"; return 1; fi
  echo "$ip welcome.$DOMAIN" >>/etc/hosts
  pctl setup --domain "$DOMAIN" --apply
  wait_for 60 curl -fsS -o /dev/null --cacert "$CA" --resolve "welcome.$DOMAIN:443:127.0.0.1" "https://welcome.$DOMAIN/"
  ! { pctl doctor || true; } | seen -q 'on trial' || return 1
  pctl reconcile; pctl ingress --check
  host/uninstall.sh --purge-data --confirm "$(hostname)"
}
# ---------------------------------------------------------------- a server that is not empty
docker_goes_too() {      # nobody else uses it any more: the packages, their entry for apt and /var/lib/docker go with the platform's data
  cd "$P"; docker compose -p other-stack down
  host/uninstall.sh --purge-data --confirm "$(hostname)"
  if [[ -x /usr/bin/docker ]]; then echo "docker is still there"; return 1; fi
  [[ -z $(ls -A /var/lib/docker 2>/dev/null) && ! -e /etc/docker/daemon.json && ! -e /etc/apt/sources.list.d/docker.sources ]]
  apt-get check -qq
}
older_docker() {      # as Docker's older instructions put it there: one line in docker.list, the key in a place of its own
  local id name key=/usr/share/keyrings/docker-archive-keyring.gpg; . /etc/os-release; id=$ID name=$VERSION_CODENAME
  . "$P/host/os.sh"; apt_get install -y -qq curl gpg ca-certificates
  curl -fsSL "https://download.docker.com/linux/$id/gpg" | gpg --batch --yes --dearmor -o "$key"
  echo "deb [arch=$(dpkg --print-architecture) signed-by=$key] https://download.docker.com/linux/$id $name stable" >/etc/apt/sources.list.d/docker.list
  apt_get update -qq; apt_get install -y -qq docker-ce docker-ce-cli containerd.io
  systemctl reset-failed docker; systemctl start docker
}
stops_before() {      # stops_before WORD... -- OPTION...: the installer names each word, ends with an error and has changed nothing
  local words=() out changed w
  while [[ $1 != -- ]]; do words+=("$1"); shift; done; shift
  touch "$OUT/before"; sleep 1
  if out=$(./install.sh "$@" 2>&1); then echo "$out"; echo "install.sh $* went ahead"; return 1; fi
  for w in "${words[@]}"; do has "$out" "$w"; done
  changed=$(find /etc/apt /etc/docker /etc/ssh /etc/systemd /etc/ufw /usr/local -newer "$OUT/before" ! -type d 2>/dev/null || true)
  [[ -z $changed && ! -e /etc/paas && ! -e /usr/local/sbin/pctl ]] || { echo "changed all the same: $changed"; return 1; }
  ! ufw status | seen -q "Status: active" || return 1
}
server_in_use() {      # R14-314, R14-317: its owner's containers would be out of sight and the web server shut off, and nobody said so
  cd "$P"; local image out; image=$(sed -nE 's/^ *image: *//p' edge/compose.yaml | head -n 1)
  older_docker; ufw --force disable
  docker run -d --name owners-shop --restart unless-stopped -v owners-files:/files -p 127.0.0.1:8099:8080 "$image" caddy respond --listen :8080 "the owner's shop"
  systemd-run -q --unit owners-web --collect python3 -m http.server 80 --directory /usr/share/doc
  wait_for 30 curl -fsS -o /dev/null http://127.0.0.1:8099/; wait_for 10 curl -fsS -o /dev/null http://127.0.0.1/
  stops_before owners-shop owners-files -- --check
  stops_before owners-shop owners-files -- --domain "$DOMAIN" --yes
  curl -fsS http://127.0.0.1:8099/ | seen -q "the owner's shop"
  docker rm -f owners-shop; docker volume rm owners-files                                   # their owner takes them elsewhere
  out=$(./install.sh --check); echo "$out"; has "$out" "This host is ready"; has "$out" "80/tcp (python3)"
  stops_before "80/tcp (python3)" -- --domain "$DOMAIN" --yes
  stops_before "ports 80 and 443, and on this server python3 has them" -- --trial --yes
  curl -fsS -o /dev/null http://127.0.0.1/
}
speaks_german() {      # R14-322: `ufw status` says "Status: Aktiv" then, which was read as a firewall that is off
  . /etc/os-release; [[ $ID != ubuntu ]] || apt_get install -y -qq language-pack-de      # Debian's packages bring their languages
  export LANG=de_DE.UTF-8 LANGUAGE=de_DE:de
  [[ $(ufw status) == "Status: Inaktiv"* ]] || { echo "ufw does not speak German here ($(ufw status | head -n 1)): this step says nothing of it"; [[ $ID != ubuntu ]]; }
}
as_su() { (umask 077; PATH=/usr/local/bin:/usr/bin:/bin:/usr/games exec "$@"); }      # R14-323: what `su` without its dash leaves root on Debian
beside_older_docker() {      # R14-313: a second entry for one repository, and apt read none of its lists from then on
  cd "$P"; local said out ours=/etc/apt/sources.list.d/docker.sources; . /etc/os-release; . host/os.sh
  speaks_german
  SUDO_FORCE_REMOVE=yes DEBIAN_FRONTEND=noninteractive apt_get remove -y -qq sudo; [[ ! -e /usr/bin/sudo ]]      # R14-324: as Debian's own installer leaves it out
  # R14-321: at this moment the system fetches its own updates, as a new server does
  systemd-run -q --unit owners-updates --collect python3 -I -c 'import fcntl, time
f = open("/var/lib/apt/lists/lock", "r+b"); fcntl.lockf(f, fcntl.LOCK_EX); time.sleep(20)'
  wait_for 10 bash -c '. host/os.sh; ! apt_idle 0'
  ufw allow 80/tcp; said=$(as_su ./install.sh --domain "$DOMAIN" --yes 2>&1) || { echo "$said"; apt_get install -y -qq sudo; return 1; }
  echo "$said"; has "$said" "has the package manager: waiting for it"
  export LC_ALL=C.UTF-8 LANGUAGE=; ufw status | seen -q "Status: active"; ufw status | seen -qE '^80/tcp +ALLOW'
  export LC_ALL=de_DE.UTF-8 LANGUAGE=de_DE:de; out=$(pctl audit || true); echo "$out"; ! seen -q "ufw not active" <<<"$out" || return 1
  [[ ! -e $ours ]]; apt-get check -qq
  curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc                   # what an installation up to 0.26 added
  printf 'Types: deb\nURIs: https://download.docker.com/linux/%s\nSuites: %s\nComponents: stable\nSigned-By: /etc/apt/keyrings/docker.asc\n' "$ID" "$VERSION_CODENAME" >"$ours"
  if apt-get check -qq; then echo "two entries with two keys are no fault here: this step says nothing"; return 1; fi
  ./install.sh --domain "$DOMAIN" --yes
  [[ ! -e $ours ]]; apt-get check -qq
  out=$(as_su /usr/local/sbin/pctl doctor || true); ! seen -q "firewall inactive" <<<"$out" || return 1
  systemctl stop owners-web; as_su host/uninstall.sh --purge-data --confirm "$(hostname)"
}

step "ssh on a second port ($SSH2)"                 ssh_second_port
step "installer --check changes nothing"            installer_check
step "installer on a clean server"                  installer_run
step "firewall and audit follow the ssh ports"       ssh_ports_followed
step "installer again (idempotent)"                 installer_again
step "memory budget fits this machine"              budget_fits
step "installer --finish refuses without a state repository" finish_refused
step "guide on a fresh install"                     guide_fresh
step "setup shows the plan first"                   setup_plan
step "setup --apply: repository, signing key, registry" setup_apply
step "installer --finish switches automation on"    finish
step "guide after setup"                            guide_after_setup
step "Bridge answers on loopback (front as paas-console)" bridge_answers
step "first app from a signed commit"               first_app
step "footprint at rest, within its budget"          footprint_at_rest
step "footprint with Bridge open, within its budget" footprint_bridge_open
step "what the timers cost while nothing happens, within its budget" routine_cost
step "starting a command: memory and CPU (measured)"  startup_cost
step "deploy latency, push to serving (within its budget)" deploy_latency
step "docker guard: what it adds to a request, within its budget" guard_cost
step "point-in-time restore of 320 MiB, within its budget" pitr_time
step "not slower or larger than the last release"      against_the_last_release
step "ingress plan"                                 ingress_plan
step "ingress --apply (own CA)"                     ingress_apply
step "ingress serves HTTPS and redirects HTTP"      https_served
step "ingress refuses names that are not routed"    https_refuses_unrouted
step "ingress --check verifies the certificate"     ingress_check
step "ingress keeps serving while Docker restarts"  https_survives_docker_restart
step "ingress is known to audit, guide and readiness" audit_knows
step "ingress --off closes the ports, and on again" ingress_off
step "ingress --intake: CI delivers without a tunnel" intake_direct
step "catalog: lists the ready-made apps"           catalog_list
step "catalog: fetch verifies every part"           catalog_fetch
step "catalog: launch starts private"               catalog_launch_private
step "catalog: publish by removing private"         catalog_publish
step "catalog: gitea, public, with its host name"   catalog_gitea
step "catalog: remove both"                         catalog_remove
step "builds without KVM: off unless switched on"    build_ctr_not_by_itself
step "builds without KVM: setup (AppArmor, BuildKit, firewall)" build_ctr_setup
step "builds without KVM: a private repository with a deploy key" build_ctr_repo
step "builds without KVM: a push is built in a container and deployed" build_ctr_deploy
step "builds without KVM: a build cannot reach this host or its apps" build_ctr_firewall
step "builds without KVM: switched off, nothing stays" build_ctr_off
step "builds in the VM: setup with nested KVM"        build_vm_setup
step "builds in the VM: a push is built and deployed" build_vm_deploy
step "builds in the VM: a build cannot reach this host or its apps" build_vm_firewall
step "builds in the VM: app removed, VM not left running" build_vm_off
step "upgrade: a repository with signed releases"    release_repo
step "upgrade: installing from a checkout trusts its release keys" install_from_checkout
step "upgrade: refuses a release signed by another key" upgrade_refuses_a_stranger
step "upgrade: refuses when no release key is trusted" upgrade_refuses_without_keys
step "upgrade: to a signed release, apps keep serving" upgrade_signed
step "upgrade: goes back by itself when health fails" upgrade_rolls_back
step "upgrade: newest release by default, then nothing to do" upgrade_to_newest
step "checkpoint: the versions and files a way back needs" checkpoint_whole
step "notify: --set and --test reach the address"    notify_test
step "notify: a serious finding is told once, then resolved" alert_on_a_serious_finding
step "notify: what could not be delivered arrives later" notify_late
step "notify: an address connected in Bridge"        notify_bridge
step "notify: --off"                                 notify_off
step "image registry: stopped, removed or hung, it comes back" registry_kept
step "everything stopped and removed by hand: one pass of the watchdog makes it again" by_hand
step "out of its network by hand, or with all of them lost: the watchdog brings every app back" out_of_its_network
step "Docker's firewall rules taken out: the watchdog brings them back, and no container stops" firewall_taken
step "the apps' way out switched off by a hardening guide's settings: back within a pass, and told" no_way_out
step "a firewall that lets nobody through to the apps is told, and the end of it" nobody_gets_through
step "pctl restart: the release that serves, in new containers" started_again
step "docker guard: nothing of the platform refused" guard_check_clean
step "realistic: what the tests need (PowerShell)"    realistic_needs
step "realistic: the host's timers paused"            realistic_pause
for t in "${REALISTIC[@]}"; do step "realistic: $t" realistic_one "$t"; done
step "realistic: the host's timers started again"     realistic_resume
step "unit tests on the installed host"             unit_tests
step "platform units' memory peaks (measured)"      unit_memory
step "doctor after everything"                      doctor_quiet
python3 -I "$P/poc/guest-versions.py" >"$OUT/ran-on.json" || true      # for the evidence: the steps from here on take Docker away
if [[ ${INSTALL_TEST_KEEP:-0} != 1 ]]; then
  step "uninstall"                                    uninstall
  step "installer again after uninstall, data kept"   reinstall
  step "uninstall with its data"                      purge
  step "trial: no domain, one command, a first app over HTTPS" trial
  step "trial: a domain of its own, then removed"     trial_ends
  step "uninstall with its data, and Docker with nobody else on it" docker_goes_too
  step "a server in use: the installer stops and says what it would hide or shut" server_in_use
  step "a server in use: installed beside an older Docker, apt goes on" beside_older_docker
fi

echo
echo "install test: $((N - FAILS)) of $N steps passed; logs in $OUT"
exit $((FAILS > 0))
