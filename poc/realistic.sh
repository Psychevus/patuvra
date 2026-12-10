#!/usr/bin/env bash
# Realistic validation in the PoC VM (after `E2E_AUTOMATION=1 poc/e2e.sh`): build the Next.js test app
# in the VM (never on the host), launch it through Bridge's wizard in a real browser, switch releases
# under live traffic (streams, SSE, WebSockets, slow requests, static assets), then exercise the
# background timers against live workloads. Evidence: ${EVIDENCE_DIR:-/root/platform-evidence}/realistic-*.{log,json}
set -euo pipefail
REPO_DIR=$(cd "$(dirname "$0")/.." && pwd); D=/var/lib/paas-poc; S="ssh -F $D/ssh/config poc"; E=${EVIDENCE_DIR:-/root/platform-evidence}; mkdir -p "$E"
"$REPO_DIR/poc/sync.sh" >/dev/null
$S 'cd /opt/platform && sudo PAAS_MODE=poc PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 host/bootstrap.sh | tail -1'
echo "== build the Next.js test app (v1, v2) in the VM"
$S 'set -e; cd /opt/platform/poc/apps/nextjs-realistic
    for v in v1 v2; do sudo docker image inspect 127.0.0.1:5000/nextjs-realistic:$v >/dev/null 2>&1 && [ -z "${REBUILD:-}" ] || { sudo docker build -q --build-arg APP_VERSION=$v -t 127.0.0.1:5000/nextjs-realistic:$v . >/dev/null; sudo docker push -q 127.0.0.1:5000/nextjs-realistic:$v >/dev/null; }; done
    for v in v1 v2; do sudo docker inspect -f "{{index .RepoDigests 0}}" 127.0.0.1:5000/nextjs-realistic:$v; done' > "$E/realistic-images.txt"
V1=$(sed -n 1p "$E/realistic-images.txt"); V2=$(sed -n 2p "$E/realistic-images.txt"); echo "v1=$V1"; echo "v2=$V2"
echo "== clean earlier test launches (the VM budget fits one Next.js app during a switch)"
$S 'sudo bash -c "systemctl stop paas-console.service; cd /root/state && git pull -q; old=\$(ls apps | grep -E \"^shop[0-9]*$\" || true)
  if [ -n \"\$old\" ]; then for a in \$old; do git rm -rq apps/\$a; done; git commit -qm \"remove earlier test launches\" && git push -q
    for a in \$old; do pctl destroy \$a production --yes >/dev/null 2>&1 || true; done; pctl reconcile >/dev/null 2>&1 || true; fi; systemctl reset-failed paas-reconcile.service 2>/dev/null || true"'
echo "== browser: integration center + launch through the wizard"
$S "sudo bash /opt/platform/tests/browser/setup-vm.sh >/dev/null 2>&1; sudo NEXTJS_IMAGE=$V1 /opt/uitest/bin/python /opt/platform/tests/browser/console_e2e.py" | tee "$E/realistic-browser.log" | grep -E 'FAIL|launch|integration|UI checks' || true
if grep -q '^FAIL' "$E/realistic-browser.log" || ! grep -q 'UI checks passed' "$E/realistic-browser.log"; then
  echo "browser checks failed: $E/realistic-browser.log"; exit 1; fi
echo "== release switch under live traffic"
APP=$($S "sudo ls -t /var/lib/paas/apps | grep -E '^shop[0-9]*$' | head -1"); echo "app launched by the browser: $APP"
$S "sudo tee /root/switch-to-v2.sh >/dev/null" <<SW
set -e; cd /root/state && git pull -q
sed -i "s|nextjs-realistic@sha256:[0-9a-f]*|nextjs-realistic@${V2##*@}|" apps/$APP/compose.yaml
grep -q "${V2##*@}" apps/$APP/compose.yaml
git commit -qam "$APP: v2" && git push -q && pctl reconcile >/dev/null
SW
$S "sudo python3 /opt/platform/tests/realistic/switch_test.py --host $APP.poc.test --switch-cmd 'bash /root/switch-to-v2.sh' --out /root/switch.json" | tee "$E/realistic-switch.log"
$S 'sudo cat /root/switch.json' > "$E/realistic-switch.json"
echo "== background timers against live workloads"
$S 'sudo bash /opt/platform/tests/realistic/timers_live.sh' | tee "$E/realistic-timers.log"
