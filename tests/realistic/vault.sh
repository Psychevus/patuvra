#!/usr/bin/env bash
# Vault (docs/vault.md) end to end in the PoC VM, as root, against the fake Bot API (tests/fakes), with a
# DISPOSABLE post-quantum owner key: the real backup service triggers the vault; a CLEAN container that has
# never seen this server (only the restore tool, the owner's key, a NEWER age than the server's, restic)
# proves the key, rebuilds the backups from "Telegram", from a Telegram Desktop export and from the offline
# recovery package (through the PowerShell script); failures alert and recover; the bot gets only "Post
# messages"; nothing is ever deleted without the owner; nothing secret lands on disk or in logs.
# Prints one JSON line per scenario and a summary. Leaves the vault unconfigured again.
set -uo pipefail
cd "$(dirname "$0")/../.."
fails=0
report() { echo "{\"scenario\":\"$1\",\"ok\":$2,\"detail\":\"$3\"}"; [[ $2 == true ]] || fails=$((fails+1)); }
TOK="7000000001:AAHk3realisticrealisticrealistic01"; CHAT=-1001000000001; PORT=18443
API="http://127.0.0.1:$PORT"; export PAAS_INTEGRATION_BASE_TELEGRAM=$API
W=$(mktemp -d); DROP=/etc/systemd/system/paas-vault.service.d
OWNER_AGE=v1.4.0; OWNER_AGE_SHA=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd   # Sigsum-verified (tools/age)
reset_vault() {
  pctl integrations disconnect telegram >/dev/null 2>&1
  rm -rf /var/lib/paas/vault /etc/paas/vault.json /etc/paas/keys/vault_sign /etc/paas/keys/vault_sign.pub "$DROP"
  systemctl daemon-reload
  pctl broker-access apply >/dev/null 2>&1      # the folder is made anew by whoever needs it first: as Bridge's own user needs it
}
cleanup() { kill "$FAKE" 2>/dev/null; reset_vault; pctl automation resume vault >/dev/null 2>&1; rm -rf "$W"; }
trap cleanup EXIT
reset_vault
T0=$(date +%s)          # logs are judged by what this run wrote: older lines may hold anything
find /var/log -type f -not -path '*/journal/*' -printf '%s\t%p\n' > "$W/logsizes"
FAKE_TG_TOKENS=$TOK python3 tests/fakes/fake_telegram.py $PORT >/dev/null 2>&1 & FAKE=$!
for _ in $(seq 1 20); do curl -s "$API/_state" >/dev/null && break; sleep 0.3; done
ctl() { curl -s -X POST -H 'Content-Type: application/json' -d "$1" "$API/_control" >/dev/null; }
tg() { curl -s "$API/_state" | jq -r ".result.$1"; }
docs_seen=0; shrunk=0
watch_docs() { local n; n=$(tg documents); (( n < docs_seen )) && shrunk=1; docs_seen=$n; }

# the owner's computer: a newer age than the server's, and a post-quantum key created there
mkdir -p "$W/owner" "$W/out"
curl -fsSL -o "$W/a.tgz" "https://github.com/FiloSottile/age/releases/download/$OWNER_AGE/age-$OWNER_AGE-linux-amd64.tar.gz"
echo "$OWNER_AGE_SHA  $W/a.tgz" | sha256sum -c --quiet && tar -C "$W" -xzf "$W/a.tgz"
"$W/age/age-keygen" -pq -o "$W/owner/key" 2>/dev/null; "$W/age/age-keygen" -y "$W/owner/key" > "$W/owner/key.pub"
# the token reaches containers through a file, never argv (auditd records argv on this host)
printf 'VAULT_BOT_TOKEN=%s\nVAULT_TELEGRAM_API=%s\n' "$TOK" "$API" > "$W/owner/env"
CLEAN=(docker run --rm --userns=host --network host -v "$W/owner:/owner:ro" -v "$PWD/pctl/vault_restore.py:/vault_restore.py:ro"
       -v "$W/age/age:/usr/local/bin/age:ro" -v /usr/local/bin/restic:/usr/local/bin/restic:ro -v "$W/out:/out"
       --env-file "$W/owner/env" python:3.12-slim)

# 0. before it is configured, the service is a quiet no-op
systemctl start paas-vault.service; r0=$(systemctl show -p Result --value paas-vault.service)
report unconfigured-noop "$([[ $r0 == success && $(tg documents) == 0 ]] && echo true || echo false)" "service result $r0, nothing sent"

# 1. the post-quantum recipient, from a file, exactly as generated (1959 characters, checksum verified)
ra=$(pctl --json vault recipient add --file "$W/owner/key.pub" --label laptop)
report pq-enroll "$([[ $(jq -r .type <<<"$ra") == mlkem768x25519 && $(jq -r .chars <<<"$ra") == 1959 && $(jq -r .mode <<<"$ra") == "post-quantum hybrid" ]] && echo true || echo false)" \
  "$(jq -r .kind <<<"$ra"), $(jq -r .chars <<<"$ra") characters, $(jq -r .fingerprint <<<"$ra"); server age $(/usr/local/bin/age --version), owner age $OWNER_AGE"

# 2. two private channels: nothing is chosen for the owner; confirming one connects with only 'Post messages'
ctl '{"add_channel": {"id": -1001000000777, "title": "family photos"}}'
c1=$(printf '%s\n' "$TOK" | pctl --json vault connect)
c2=$(printf '\n' | pctl --json vault connect --chat "$CHAT")
FP=$(pctl --json vault status | jq -r .signer)
report connect-confirm "$([[ $(jq -r '.choices|length' <<<"$c1") == 2 && $(jq -r .status <<<"$c1") != connected && $(jq -r .status <<<"$c2") == connected && $(jq -r .caps.post.state <<<"$c2") == granted && $FP == SHA256:* ]] && echo true || echo false)" \
  "without --chat: $(jq -r '.caps.channel.detail' <<<"$c1"); confirmed with --chat: $(jq -r .caps.channel.detail <<<"$c2"), post $(jq -r .caps.post.state <<<"$c2"), index: $(jq -r .caps.index.detail <<<"$c2")"

# 3. the real backup unit triggers the vault (OnSuccess) with the test endpoint
mkdir -p "$DROP"; printf '[Service]\nEnvironment=PAAS_INTEGRATION_BASE_TELEGRAM=%s\n' "$API" > "$DROP/test-endpoint.conf"; systemctl daemon-reload
sleep 2; for _ in $(seq 60); do [[ $(systemctl show -p ActiveState --value paas-vault.service) == activating ]] || break; sleep 1; done     # connect may have started the first copy already
systemctl start paas-backup.service
for _ in $(seq 1 120); do [[ $(systemctl show -p ActiveState --value paas-vault.service) == inactive && $(tg documents) -gt 0 ]] && break; sleep 2; done
st=$(pctl --json vault status); watch_docs
curl -s "$API/_export?dir=$W/out/export" >/dev/null
nonpq=0; for f in "$W"/out/export/files/*; do [[ $(python3 -c "import sys; sys.path.insert(0,'pctl'); import vault_restore as v; print(v.age_stanzas(open('$f','rb').read()))") == "['mlkem768x25519']" ]] || nonpq=$((nonpq+1)); done
report backup-triggers-vault "$([[ $(jq -r .fresh <<<"$st") == true && $(tg 'index|length') == 1 && $(tg 'pins|length') == 0 && $nonpq == 0 && $(jq -r .volumes <<<"$st") -ge 1 ]] && echo true || echo false)" \
  "generation $(jq -r .generation <<<"$st"): $(jq -r .files <<<"$st") files, $(jq -r .volumes <<<"$st") volumes, $(jq -r .bytes <<<"$st") bytes, every file ML-KEM-768+X25519 only ($nonpq other); 1 index message, not pinned by the post-only bot"

# 4. the owner proves the key on their own computer: a harmless key-check file
ch=$(pctl --json vault challenge --out "$W/out/rec")
code=$("${CLEAN[@]}" sh -c "age -d -i /owner/key /out/rec/$(basename "$(jq -r .file <<<"$ch")")" 2>&1 | sed -n 's/^Confirmation code: //p')
vr=$(pctl --json vault challenge verify "$code" 2>/dev/null)
report key-check "$([[ -n $code && $(jq -r .verified <<<"$vr") == true && $(jq -r '.stanzas|join(",")' <<<"$ch") == mlkem768x25519 ]] && echo true || echo false)" \
  "armored key-check file ($(jq -r .bytes <<<"$ch") bytes, $(jq -r '.stanzas|join(",")' <<<"$ch")) decrypted with age $OWNER_AGE in a clean container; code ${code:+read and }accepted: $(jq -r .verified <<<"$vr")"

# 5. a clean machine rebuilds the repository from Telegram, checks every byte and restores a file
ctl "{\"owner_pin\": $(tg 'index[0]')}"                                   # what the owner does once in Telegram
want=$(sha256sum /etc/paas/platform.toml | cut -c1-64)
log=$("${CLEAN[@]}" sh -c "test ! -e /etc/paas && test ! -e /var/lib/paas && python3 /vault_restore.py fetch --chat $CHAT --identity /owner/key --out /out/r --check --signer $FP \
  && restic -r /out/r/repo --password-file /out/r/kit/keys/restic.pass --no-cache restore latest --tag paas --include /etc/paas/platform.toml --target /out/x >/dev/null \
  && sha256sum /out/x/etc/paas/platform.toml" 2>&1)
got=$(tail -1 <<<"$log" | cut -c1-64); proof=$(grep -o 'PVPROOF1 [^ ]*' <<<"$log" | head -1)
pr=$(pctl --json vault proof "$proof" 2>/dev/null | jq -r .check)
report clean-machine-restore "$([[ $got == "$want" && $log == *"restic check --read-data: ok"* && $pr == ok ]] && echo true || echo false)" \
  "$(grep -o 'rebuilt [0-9]* repository files ([0-9]* bytes)' <<<"$log"); found through the pinned index; restic check ok; platform.toml identical; proof recorded ($pr)"

# 6. a Telegram Desktop export (no bot at all) rebuilds the same repository
log=$("${CLEAN[@]}" python3 /vault_restore.py folder /out/export --identity /owner/key --out /out/e --check --signer "$FP" 2>&1)
report export-restore "$([[ $log == *"restic check --read-data: ok"* ]] && echo true || echo false)" "$(grep -o 'rebuilt [0-9]* repository files' <<<"$log") from $(ls "$W/out/export/files" | wc -l) exported files"

# 7. the offline recovery package: no Telegram, no bot, no server; restored through Restore-Vault.ps1 in PowerShell
pk=$(pctl --json vault package --out "$W/out/pkg"); mkdir -p "$W/out/pkgx"; (cd "$W/out/pkgx" && python3 -m zipfile -e "$W/out/pkg/$(basename "$(jq -r .file <<<"$pk")")" .)
log=$(docker run --rm --userns=host --network host -v "$W/owner:/owner:ro" -v "$W/age/age:/usr/local/bin/age:ro" -v /usr/local/bin/restic:/usr/local/bin/restic:ro \
  -v "$W/out:/out" -w /out/pkgx mcr.microsoft.com/powershell:lts-ubuntu-22.04 sh -c \
  "apt-get -qq update >/dev/null && apt-get -qq install -y python3 >/dev/null 2>&1; pwsh -NoProfile -File ./Restore-Vault.ps1 -Key /owner/key -KeyCheck /out/rec/$(basename "$(jq -r .file <<<"$ch")") \
   && pwsh -NoProfile -File ./Restore-Vault.ps1 -Key /owner/key -Signer $FP -Out /out/p" 2>&1)
pproof=$(grep -o 'PVPROOF1 [^ ]*' <<<"$log" | head -1); ppr=$(pctl --json vault proof "$pproof" 2>/dev/null | jq -r .gen)
report package-powershell "$([[ $log == *"files match SHA256SUMS"* && $log == *"Your key works"* && $log == *"restic check --read-data: ok"* && $ppr -ge 1000000 ]] && echo true || echo false)" \
  "$(jq -r .bytes <<<"$pk") bytes, $(jq -r .volumes <<<"$pk") volumes; PowerShell $(grep -o 'package: [0-9]* files match SHA256SUMS' <<<"$log"); key check ok; $(grep -o 'rebuilt [0-9]* repository files' <<<"$log"); proof recorded (package generation $ppr)"

# 8. Telegram failing: the push fails cleanly, Bridge and the channel are told, the next push recovers
pctl backup run >/dev/null 2>&1
ctl '{"fail": {"method": "sendDocument", "code": 500, "times": 4}}'      # one push worth of retries
pctl vault push >/dev/null 2>&1; f=$?
s1=$(pctl --json vault status); ev=$(grep -c '"vault.failed"' /var/lib/paas/events.jsonl); alert=$(tg 'texts|length')
pctl vault push >/dev/null 2>&1; s2=$(pctl --json vault status); watch_docs
report failure-and-recovery "$([[ $f != 0 && $(jq -r .last_push.ok <<<"$s1") == false && $ev -ge 1 && $alert == 1 && $(jq -r .last_push.ok <<<"$s2") == true && $(tg 'texts|length') == 0 ]] && echo true || echo false)" \
  "failed at $(jq -r .last_push.stage <<<"$s1") ($(jq -r .last_push.error <<<"$s1")); 1 generic alert in the channel; next push ok, alert removed"

# 9. the owner can pause it like any other job
pctl automation pause vault --reason "vault test" >/dev/null; n0=$(tg documents); pctl backup run >/dev/null 2>&1
systemctl start paas-vault.service; skipped=$(journalctl -u paas-vault.service -n 20 --no-pager | grep -c paused)
pctl automation resume vault >/dev/null
report pause "$([[ $(tg documents) == "$n0" && $skipped -ge 1 ]] && echo true || echo false)" "paused: nothing sent ($n0 documents before and after)"

# 10. a second post-quantum key starts a new generation; the previous one is KEPT until the owner decides
"$W/age/age-keygen" -pq -o "$W/owner/paper" 2>/dev/null; "$W/age/age-keygen" -y "$W/owner/paper" > "$W/owner/paper.pub"
pctl vault recipient add --file "$W/owner/paper.pub" --label paper >/dev/null
before=$(tg documents); r=$(pctl --json vault push); watch_docs; s3=$(pctl --json vault status)
report rotation-keeps-old "$([[ $(jq -r .new_generation <<<"$r") == *recipients* && $(tg documents) == $(( before + $(jq -r .uploaded_volumes <<<"$r") + 1 )) && $(jq -r '.retired|length' <<<"$s3") == 1 ]] && echo true || echo false)" \
  "generation $(jq -r .generation <<<"$r"): $(jq -r .uploaded_volumes <<<"$r") volumes + 1 manifest added; generation $(jq -r '.retired[0].gen' <<<"$s3") kept ($(jq -r '.retired[0].count' <<<"$s3") messages) until the owner decides"

# 11. least privilege and no silent deletion over the whole run
calls=$(tg calls)
report least-privilege "$([[ $shrunk == 0 && $(jq -r '.pinChatMessage // 0' <<<"$calls") -le 1 && $(tg 'pins|length') == 1 ]] && echo true || echo false)" \
  "bot rights: post only; documents never decreased; pin attempts $(jq -r '.pinChatMessage // 0' <<<"$calls") (refused, owner pinned by hand); index edits $(jq -r '.editMessageText // 0' <<<"$calls")"

# 12. nothing secret on disk or in logs: no token, no owner private key anywhere on the server
# patterns come from a file: a secret on grep's own command line would land in the audit log
{ echo "${TOK#*:}"; grep AGE-SECRET-KEY "$W/owner/key" "$W/owner/paper" -h; } > "$W/owner/patterns"
where=$( (grep -rlsF -f "$W/owner/patterns" /etc/paas /var/lib/paas 2>/dev/null
          find /var/log -type f -not -path '*/journal/*' | while read -r f; do
            off=$(awk -F'\t' -v f="$f" '$2 == f {print $1}' "$W/logsizes"); tail -c +$((${off:-0} + 1)) "$f" 2>/dev/null | grep -qaF -f "$W/owner/patterns" && echo "$f"; done
          journalctl --since "@$T0" --no-pager 2>/dev/null | grep -qF -f "$W/owner/patterns" && echo journal) | tr '\n' ' ')
report no-secrets-leak "$([[ -z $where ]] && echo true || echo false)" "token or owner PQ key found in: ${where:-nowhere} (all of /etc/paas and /var/lib/paas; what this run added to /var/log and the journal)"

echo "{\"summary\":\"$([[ $fails == 0 ]] && echo ALL PASSED || echo "$fails FAILED")\"}"
exit $((fails > 0))
