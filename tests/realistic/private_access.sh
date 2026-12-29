#!/usr/bin/env bash
# Private access over WireGuard (docs/access.md), end to end in the PoC VM, as root:
# simulated devices live in network namespaces with their own WireGuard keys and reach the host over a veth
# pair, exactly as a phone reaches the public endpoint. Prints one JSON line per scenario and a summary.
# Leaves the access configuration in place (and removes the namespaces) so a reboot test can follow.
set -uo pipefail
HOSTNAME_=bridge.poc.test; H=10.147.83.1; fails=0
report() { echo "{\"scenario\":\"$1\",\"ok\":$2,\"detail\":\"$3\"}"; [[ $2 == true ]] || fails=$((fails+1)); }
W=$(mktemp -d); trap 'rm -rf "$W"; for n in dev1 dev2; do ip netns del $n 2>/dev/null; done; ip link del veth-h1 2>/dev/null; ip link del veth-h2 2>/dev/null' EXIT
EP=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')

# 0. enable, certificate (self-signed for the test name, installed through the real deploy hook)
pctl access enable --host $HOSTNAME_ --endpoint-v4 "$EP" >/dev/null || { echo "enable failed"; exit 1; }
for d in laptop phone; do pctl access remove $d >/dev/null 2>&1; done     # a previous run's test devices
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$HOSTNAME_" \
  -addext "subjectAltName=DNS:$HOSTNAME_" -keyout "$W/privkey.pem" -out "$W/fullchain.pem" 2>/dev/null
RENEWED_LINEAGE=$W pctl access acme-deploy >/dev/null
st=$(systemctl is-active paas-wg.service)/$(systemctl is-active paas-console-wg.socket)
report enable "$([[ $st == active/active ]] && echo true || echo false)" "paas-wg.service/socket: $st; endpoint $EP"

device() {   # device <ns> <hostveth> <subnet-octet> <privkey> <server-pub> <ip>
  local ns=$1 hv=$2 o=$3
  ip netns add $ns; ip link add $hv type veth peer name veth-d; ip link set veth-d netns $ns
  ip addr add 172.31.$o.1/30 dev $hv; ip link set $hv up
  ip netns exec $ns ip addr add 172.31.$o.2/30 dev veth-d; ip netns exec $ns ip link set veth-d up; ip netns exec $ns ip link set lo up
  ip netns exec $ns ip route add default via 172.31.$o.1
  ip netns exec $ns ip link add wg0 type wireguard
  printf '%s\n' "$4" > "$W/$ns.key"
  ip netns exec $ns wg set wg0 private-key "$W/$ns.key" peer "$5" endpoint "$EP:51820" allowed-ips "$H/32" persistent-keepalive 25
  ip netns exec $ns ip addr add $6/32 dev wg0; ip netns exec $ns ip link set wg0 up; ip netns exec $ns ip route add $H/32 dev wg0
}
SPUB=$(wg show paas-wg public-key)
K1=$(wg genkey); P1=$(printf '%s\n' "$K1" | wg pubkey)
K2=$(wg genkey)
pctl access add laptop --pubkey "$P1" --role admin >/dev/null
IP1=$(jq -r .devices.laptop.ip /etc/paas/access/wireguard.json)
device dev1 veth-h1 251 "$K1" "$SPUB" "$IP1"
device dev2 veth-h2 252 "$K2" "$SPUB" 10.147.83.200        # never registered
C() { ip netns exec "$1" curl -s -m 6 --resolve "$HOSTNAME_:443:$H" --cacert "$W/fullchain.pem" "${@:2}"; }

# 1. a registered device: TLS, static console, session minted for the device, API with its role
code=$(C dev1 -o /dev/null -w '%{http_code}' "https://$HOSTNAME_/")
tok=$(C dev1 -X POST -H 'Content-Type: application/json' -d '{}' "https://$HOSTNAME_/api/session/access" | jq -r .token)
role=$(C dev1 -H "Authorization: Bearer $tok" "https://$HOSTNAME_/api/session" | jq -r .role)
ov=$(C dev1 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $tok" "https://$HOSTNAME_/api/overview")
tls=$(C dev1 -o /dev/null -w '%{ssl_verify_result}' "https://$HOSTNAME_/")
report registered-device "$([[ $code == 200 && $role == admin && $ov == 200 && $tls == 0 ]] && echo true || echo false)" \
  "index $code, session role $role, overview $ov, certificate verified ($tls)"

# 2. an unregistered key gets no handshake, hence no connection at all
c2=$(C dev2 -o /dev/null -w '%{http_code}' "https://$HOSTNAME_/"); hs=$(ip netns exec dev2 wg show wg0 latest-handshakes | awk '{print $2}')
report unregistered-key "$([[ $c2 == 000 && ${hs:-0} == 0 ]] && echo true || echo false)" "http $c2, handshake ${hs:-0} (WireGuard answers nothing)"

# 3. the listener is bound to the interface: the same address reached over the veth (not WireGuard) fails
ip netns exec dev1 ip route replace $H/32 via 172.31.251.1
c3=$(C dev1 -o /dev/null -w '%{http_code}' "https://$HOSTNAME_/")
ip netns exec dev1 ip route replace $H/32 dev wg0
report bound-to-interface "$([[ $c3 == 000 ]] && echo true || echo false)" "same address outside the tunnel: http $c3"

# 4. a device reaches nothing behind the host: a container (Docker's raw rules and ours) and another
#    network the host routes to (only the paas_wg forward hook stands in the way)
ctr=$(docker ps -q | head -1); cip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$ctr" | awk '{print $1}')
ip netns exec dev1 wg set wg0 peer "$SPUB" allowed-ips "$H/32,$cip/32,172.31.252.2/32"
ip netns exec dev1 ip route add "$cip/32" dev wg0; ip netns exec dev1 ip route add 172.31.252.2/32 dev wg0
cnt() { nft list table inet paas_wg | grep -o 'packets [0-9]*' | head -1 | awk '{print $2}'; }
before=$(cnt)
c4=$(ip netns exec dev1 curl -s -m 4 -o /dev/null -w '%{http_code}' "http://$cip:80/")
ip netns exec dev1 ping -c 3 -W 1 -q 172.31.252.2 >/dev/null 2>&1 && p4=reply || p4=none
after=$(cnt)
ip netns exec dev1 wg set wg0 peer "$SPUB" allowed-ips "$H/32"
ip netns exec dev1 ip route del "$cip/32" dev wg0; ip netns exec dev1 ip route del 172.31.252.2/32 dev wg0
report no-forwarding "$([[ -n $cip && $c4 == 000 && $p4 == none && $after -gt $before ]] && echo true || echo false)" \
  "container $cip: http $c4; routed neighbour: $p4, dropped $((after-before)) packets at the paas_wg forward hook"

# 5. a token is bound to its device; the CLI's SSH token does not work through the tunnel
cli=$(pctl console --role admin | sed -n 's/.*#k=\([A-Za-z0-9_-]*\).*/\1/p' | head -1)
c5=$(C dev1 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $cli" "https://$HOSTNAME_/api/session")
id=$(pctl console --list | jq -r '[.[] | select(.device == null)][0].id'); pctl console --revoke "$id" >/dev/null
report device-bound-tokens "$([[ $c5 == 401 ]] && echo true || echo false)" "SSH session token through WireGuard: $c5"

# 6. adding a device is live: the interface is not restarted and a connected device is not interrupted
t0=$(systemctl show -p ActiveEnterTimestampMonotonic --value paas-wg.service)
P2=$(printf '%s\n' "$K2" | wg pubkey); pctl access add phone --pubkey "$P2" --role read >/dev/null
IP2=$(jq -r .devices.phone.ip /etc/paas/access/wireguard.json)
c8=$(C dev1 -o /dev/null -w '%{http_code}' "https://$HOSTNAME_/")
ip netns exec dev2 ip addr flush dev wg0; ip netns exec dev2 ip addr add "$IP2/32" dev wg0; ip netns exec dev2 ip route replace $H/32 dev wg0
c9=000; for _ in $(seq 1 10); do c9=$(C dev2 -o /dev/null -w '%{http_code}' "https://$HOSTNAME_/"); [[ $c9 == 200 ]] && break; sleep 2; done
t1=$(systemctl show -p ActiveEnterTimestampMonotonic --value paas-wg.service)
report live-sync "$([[ $t0 == "$t1" && $c8 == 200 && $c9 == 200 ]] && echo true || echo false)" \
  "phone added without restarting paas-wg; laptop meanwhile $c8; phone $c9"

# 7. downgrade and removal take effect on the next request
jq '.devices.laptop.role = "read"' /etc/paas/access/wireguard.json > "$W/s" && cp "$W/s" /etc/paas/access/wireguard.json
r6=$(C dev1 -H "Authorization: Bearer $tok" "https://$HOSTNAME_/api/session" | jq -r .role)
m6=$(C dev1 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $tok" -d '{"app":"hello","env":"staging"}' "https://$HOSTNAME_/api/rollback")
jq '.devices.laptop.role = "admin"' /etc/paas/access/wireguard.json > "$W/s" && cp "$W/s" /etc/paas/access/wireguard.json
rm=$(pctl access remove laptop | jq -r .sessions_revoked)
c6=$(C dev1 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $tok" "https://$HOSTNAME_/api/session")
report revocation "$([[ $r6 == read && $m6 == 403 && $c6 == 000 && $rm -ge 1 ]] && echo true || echo false)" \
  "downgraded role $r6 (rollback $m6); removed: $rm session(s) revoked, connection $c6"

# 8. the SSH recovery path is untouched
lt=$(pctl console --role read | sed -n 's/.*#k=\([A-Za-z0-9_-]*\).*/\1/p' | head -1)
c7=$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $lt" http://127.0.0.1:7070/api/session)
pctl console --revoke "$(pctl console --list | jq -r '[.[] | select(.role == "read")][0].id')" >/dev/null
report ssh-recovery-path "$([[ $c7 == 200 ]] && echo true || echo false)" "127.0.0.1:7070 with a CLI token: $c7"

# 9. another port takes the firewall rule along; one that another program holds leaves the port that worked
port() { wg show paas-wg listen-port; }
fw() { ufw status | sed -n 's|^\([0-9]*\)/udp .*paas private access.*|\1|p' | sort -u | paste -sd,; }
en() { pctl access enable --host $HOSTNAME_ --endpoint-v4 "$EP" --port "$1" >"$W/en" 2>&1; }
on_fw=$(ufw status | grep -c '^Status: active')
want() { [[ $(port) == "$1" ]] && { [[ $on_fw == 0 ]] || [[ $(fw) == "$1" ]]; }; }
en 51999; want 51999 && moved=yes || moved="port $(port), firewall $(fw)"
python3 -c 'import socket,time
for f,a in ((2,"0.0.0.0"),(10,"::")):
    try:
        s=socket.socket(f,2); f==10 and s.setsockopt(41,26,1); s.bind((a,51998)); globals()["s%d"%f]=s
    except OSError: pass
time.sleep(60)' & holder=$!
sleep 1; en 51998; taken=$?; why=$(tail -1 "$W/en" | cut -c1-160 | tr -d '"\\'); want 51999 && kept=yes || kept="port $(port), firewall $(fw)"
kill $holder; en 51820; want 51820 && back=yes || back="port $(port), firewall $(fw)"
report another-port "$([[ $moved == yes && $taken != 0 && $kept == yes && $back == yes ]] && echo true || echo false)" \
  "moved: $moved; a taken port: exit $taken ($why), the old one kept: $kept; back: $back"

# 10. switched off it stays off: removing a device does not open it again
pctl access disable >/dev/null 2>&1; pctl access remove phone >/dev/null 2>&1; rmrc=$?
off="$(systemctl is-active paas-wg.service)/$([[ -e /sys/class/net/paas-wg ]] && echo there || echo gone)/firewall:$(fw)/$(pctl access status 2>/dev/null | jq -r .providers.wireguard.enabled)"
en 51820
report off-stays-off "$([[ $rmrc == 0 && $off == inactive/gone/firewall:/false && $(systemctl is-active paas-wg.service) == active ]] && echo true || echo false)" \
  "after disable and the removal of a device: $off; enabled again: $(systemctl is-active paas-wg.service)"

echo "{\"summary\":\"$([[ $fails == 0 ]] && echo ALL PASSED || echo "$fails FAILED")\"}"
exit $((fails > 0))
