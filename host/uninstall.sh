#!/usr/bin/env bash
# Remove the platform from this host. It shows what it will do and asks first. Your data stays unless --purge-data.
#   sudo host/uninstall.sh                 # the platform's containers, units, commands and sudo rules; keeps Docker and data
#   sudo host/uninstall.sh --dry-run       # only show what would be removed and what would stay
#   sudo host/uninstall.sh --yes           # without the question (scripts)
#   sudo host/uninstall.sh --purge-docker  # also remove the Docker CE packages, their apt source and the Docker settings
#   sudo host/uninstall.sh --purge-data    # ALSO delete every volume, backup copy and key (/etc/paas, /var/lib/paas*, and
#                                          # Docker with /var/lib/docker): asks for this host's name, or takes
#                                          # --confirm HOSTNAME; --yes is not enough. It cannot be undone.
# Only what carries the platform's labels is touched. Containers, networks and volumes of anything else on this host stay,
# and while there are any, Docker and /var/lib/docker stay too.
# Exit: 0 done; 1 something of the platform is left (it says what); 2 refused, nothing was changed.
#
# Up to 0.25 this ran `docker compose down` for every Compose project of the host, whoever's it was, deleted
# /var/lib/docker without a question, and left the sockets, the sudo rules and the services' containers behind.
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
R=${PAAS_UNINSTALL_ROOT:-}       # tests: a directory in place of /
say()    { printf '[uninstall] %s\n' "$*"; }
refuse() { printf '[uninstall] %s\n[uninstall] nothing was changed\n' "$1" >&2; exit 2; }

PURGE_DOCKER=0; PURGE_DATA=0; DRY=0; YES=0; CONFIRM=; HOST=$(hostname)
while (($#)); do
  case $1 in
    --purge-docker) PURGE_DOCKER=1 ;;
    --purge-data)   PURGE_DOCKER=1; PURGE_DATA=1 ;;
    --dry-run)      DRY=1 ;;
    -y|--yes)       YES=1 ;;
    --confirm)      [[ -n ${2:-} ]] || refuse "--confirm needs this host's name ($HOST)"; CONFIRM=$2; shift ;;
    -h|--help)      sed -n '2,13s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *)              refuse "unknown option $1 (see: host/uninstall.sh --help)" ;;
  esac
  shift
done
[[ $EUID -eq 0 || -n $R ]] || refuse "run it as root: sudo host/uninstall.sh"
if [[ -d $R/var/lib/paas-upgrades ]] && ! flock -n "$R/var/lib/paas-upgrades" true; then
  refuse "an upgrade is running on this host: wait until it has ended (its log is in /var/lib/paas-upgrades)"
fi
read -r PRODUCT_ID REGISTRIES < <(python3 -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import product, standalone
print(product.PRODUCT["id"], *standalone.REGISTRY_NAMES)' "$REPO_DIR/pctl") || true
[[ ${PRODUCT_ID:-} =~ ^[a-z][a-z0-9-]{1,30}$ ]] || refuse "bad product id: ${PRODUCT_ID:-none}"

# --------------------------------------------------------------------------------------- what is here, and whose is it
DOCKER=absent                                    # absent | stopped | running
if command -v docker >/dev/null; then
  DOCKER=stopped; if docker info >/dev/null 2>&1; then DOCKER=running; fi
fi
# every container, network and volume pctl makes has one of these; a registry's volume has none (`docker run -v` made
# it), nor has a volume an image declares: those are known by the container that mounts them, or the registry's name
LABELS=(paas.managed paas.platform paas.app paas.service-name paas.drill paas.rehearsal paas.step)
marks() { local l; for l in "${LABELS[@]}"; do printf '{{.Label "%s"}}' "$l"; done; }
has()   { local x=$1 y; shift; for y in "$@"; do [[ $x != "$y" ]] || return 0; done; return 1; }
apps=(); services=(); names=(); others=(); projects=(); volumes=(); foreign_volumes=(); networks=()
ask()   { docker "$@" || { echo "[uninstall] docker $1 failed: stopping here, run this again" >&2; exit 1; }; }
survey() {
  local id name project managed mark v containers vols nets mounted=
  apps=(); services=(); names=(); others=(); projects=(); volumes=(); foreign_volumes=(); networks=()
  [[ $DOCKER == running ]] || return 0
  # asked for first: a list Docker did not give is not an empty one
  containers=$(ask ps -a --no-trunc --format "{{.ID}}|{{.Names}}|{{.Label \"com.docker.compose.project\"}}|{{.Label \"paas.managed\"}}|$(marks)")
  vols=$(ask volume ls --format "{{.Name}}|{{.Label \"com.docker.compose.project\"}}|$(marks)")
  nets=$(ask network ls --format "{{.Name}}|{{.Label \"com.docker.compose.project\"}}|$(marks)")
  while IFS='|' read -r id name project managed mark; do
    [[ -n $id ]] || continue
    if [[ -z $mark ]]; then others+=("$name${project:+ (project $project)}"); continue; fi
    names+=("$name")
    [[ -z $project ]] || has "$project" "${projects[@]}" || projects+=("$project")
    if [[ $managed == true ]]; then apps+=("$id"); else services+=("$id"); fi
  done <<<"$containers"
  ((${#names[@]} == 0)) || mounted=$(ask inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' \
    "${apps[@]}" "${services[@]}")
  while read -r v; do
    [[ -z $v ]] || has "$v" "${volumes[@]}" || volumes+=("$v")
  done <<<"$mounted"
  while IFS='|' read -r name project mark; do
    [[ -n $name ]] || continue
    has "$name" "${volumes[@]}" && continue
    # shellcheck disable=SC2086  # the names, one word each
    if [[ -n $mark ]] || has "$name" $REGISTRIES || { [[ -n $project ]] && has "$project" "${projects[@]}"; }; then
      volumes+=("$name")
    else foreign_volumes+=("$name"); fi
  done <<<"$vols"
  while IFS='|' read -r name project mark; do
    [[ -n $name ]] || continue
    if [[ -n $mark ]] || { [[ -n $project ]] && has "$project" "${projects[@]}"; }; then networks+=("$name"); fi
  done <<<"$nets"
}
survey
docker_home=$(python3 -I -B "$REPO_DIR/pctl/dockerconf.py" home "$R/etc/docker/daemon.json") || docker_home=/var/lib/docker
# Containers and volumes from before the platform: an installation up to 0.26 went ahead and gave Docker another directory. It does not know them since
# then, and nobody was asked before they went with /var/lib/docker (R14-314)
while read -r kind name; do
  [[ " ${names[*]} ${volumes[*]} ${others[*]} ${foreign_volumes[*]} " != *" $name "* ]] || continue
  if [[ $kind == container ]]; then others+=("$name (from before the platform)"); else foreign_volumes+=("$name"); fi
done < <(python3 -I -B "$REPO_DIR/pctl/dockerconf.py" holds "$R$docker_home")
SHARED=0; ((${#others[@]} + ${#foreign_volumes[@]} == 0)) || SHARED=1     # someone else uses this Docker too

if [[ $DOCKER == stopped ]] && ((PURGE_DOCKER)); then      # not known is not the same as nothing there
  refuse "Docker is installed but does not answer, so what else it holds is not known: start it first (systemctl start docker)"
fi

# ------------------------------------------------------------------------------------------------------- say it, ask
list() { local IFS=' '; printf '%s\n' "$*" | fold -s -w 100 | sed 's/^/[uninstall]     /'; }
say "remove ${PRODUCT_ID} from $HOST:"
say "  - its units (paas-*), its commands, /usr/local/lib/$PRODUCT_ID, /usr/local/lib/paas, /usr/local/share/$PRODUCT_ID and its sudo rules"
if ((${#names[@]})); then say "  - ${#names[@]} container(s) and ${#networks[@]} network(s) of its own:"; list "${names[@]}"; fi
[[ $DOCKER != stopped ]] || say "  - NOT its containers: Docker does not answer (systemctl start docker, then run this again)"
if ((PURGE_DATA)); then
  say "  - ALL ITS DATA AND KEYS: /etc/paas, /var/lib/paas, /var/lib/paas-*, /var/log/paas-*, ${#volumes[@]} volume(s)"
  ((${#volumes[@]} == 0)) || list "${volumes[@]}"
fi
if ((PURGE_DOCKER && !SHARED)); then
  say "  - Docker CE$( ((!PURGE_DATA)) || printf ' and everything in /var/lib/docker')"
fi
say "stays:"
((PURGE_DATA)) || say "  - the data: ${#volumes[@]} volume(s), /etc/paas (keys and settings), /var/lib/paas, /var/lib/paas-*"
if ((PURGE_DATA)); then      # the owner chose these places: where the guides put them, and what the backups' setting says
  places=(/srv/git/state.git /var/backups/paas)
  repo=$(sed -nE "s/^(export )?RESTIC_REPOSITORY=[\"']?(\/[^\"' ]*).*/\\2/p" "$R/etc/paas/backup.env" 2>/dev/null | tail -1) || true
  [[ -z $repo || $repo/ == /var/backups/paas/* || $repo == /var/lib/paas* ]] || places+=("$repo")
  for d in "${places[@]}"; do
    [[ ! -e $R$d ]] || say "  - $d: delete it by hand if it should go too (backups cannot be opened without the deleted keys)"
  done
  ((SHARED)) || [[ $docker_home == /var/lib/docker ]] || say "  - $docker_home, where this server's owner put Docker's data (data-root): what is left in it, delete it by hand"
fi
if ((SHARED)); then
  say "  - Docker, with ${#others[@]} container(s) and ${#foreign_volumes[@]} volume(s) that are not the platform's:"
  list "${others[@]}" "${foreign_volumes[@]}"
elif ((!PURGE_DOCKER)); then say "  - Docker and its settings (/etc/docker/daemon.json)"; fi
say "  - this server's SSH, firewall, audit and update settings, the paas-* users and groups, age and restic in /usr/local/bin"
((!DRY)) || { say "dry run: nothing was changed"; exit 0; }
if ((PURGE_DATA)); then
  if [[ -z $CONFIRM && -t 0 ]]; then
    read -r -p "[uninstall] This deletes the data and the keys that open its backups, and cannot be undone. Type this host's name to go on: " CONFIRM || true
  fi
  [[ $CONFIRM == "$HOST" ]] || refuse "--purge-data needs this host's name: type it when asked, or add --confirm $HOST"
elif ((!YES)); then
  [[ -t 0 ]] || refuse "there is no terminal to ask on: add --yes"
  read -r -p "[uninstall] Go on? [y/N] " answer || true
  [[ ${answer:-} =~ ^([yY]|[yY][eE][sS])$ ]] || refuse "not confirmed"
fi

# ------------------------------------------------------------------------------------------------------------- units
LEFT=()
say "stopping its timers, sockets and units"
units() { systemctl list-unit-files --no-legend "paas-*.$1" 2>/dev/null | awk '{print $1}'; }
ingress=0; if systemctl is-enabled -q paas-ingress.service 2>/dev/null || systemctl is-active -q paas-ingress.service 2>/dev/null; then ingress=1; fi
# by name: `disable` takes no glob. What starts a unit goes first (timers, paths, sockets), so nothing comes back while
# the rest stops. paas-registry-fence leaves its table loaded (no open registry meanwhile): it goes after the containers
for kind in timer path socket service; do
  mapfile -t found < <(units "$kind")
  ((${#found[@]} == 0)) || systemctl disable --now "${found[@]}" >/dev/null 2>&1 || true
done
systemctl stop 'paas-*.service' 'paas-*.socket' 'paas-*.timer' 'paas-*.path' >/dev/null 2>&1 || true    # loaded without a file
if ((ingress)); then                                                      # direct HTTPS (pctl ingress): close what it opened
  if command -v ufw >/dev/null; then for port in 80 443; do ufw delete allow "$port/tcp" >/dev/null 2>&1 || true; done; fi
  say "direct HTTPS stopped; ports 80 and 443 closed in ufw"
fi

# -------------------------------------------------------------------------------------------------------- containers
images=()
if [[ $DOCKER == running ]]; then
  survey                                         # again: a deploy or a job that ran until now may have started one
  if ((${#names[@]})); then
    say "stopping ${#names[@]} container(s): apps first, then the data services (each gets its own time to finish)"
    ((!PURGE_DATA)) || mapfile -t images < <(docker inspect -f '{{.Image}}' "${apps[@]}" "${services[@]}" | sort -u)
    ((${#apps[@]} == 0)) || docker stop "${apps[@]}" >/dev/null || true
    ((${#services[@]} == 0)) || docker stop "${services[@]}" >/dev/null || true
    docker rm -f "${apps[@]}" "${services[@]}" >/dev/null || true           # without -v: a volume no one named stays too
  fi
  for n in "${networks[@]}"; do docker network rm "$n" >/dev/null || LEFT+=("network $n"); done
  nft delete table bridge paas_services 2>/dev/null || true        # kept their apps apart: another network may get those addresses now
  nft delete table inet paas_egress 2>/dev/null || true             # where some apps could go (docs/egress.md)
  ip address del 169.254.53.53/32 dev lo 2>/dev/null || true       # and the address of the names they asked
  [[ -n $(docker ps -q --filter publish=5000 2>&1) ]] || nft delete table inet paas_registry 2>/dev/null || true    # port 5000 is anybody's again
  ! command -v ufw >/dev/null || ufw delete allow in from 172.30.0.0/16 to 169.254.53.53 port 15353 >/dev/null 2>&1 || true
  if command -v ufw >/dev/null; then             # the ports that apps could have (docs/ports.md)
    for port in $(ufw show added 2>/dev/null | sed -n "s/^ufw allow \([0-9:]*\/tcp\) comment 'paas app port'$/\1/p"); do ufw delete allow "$port" >/dev/null 2>&1 || true; done
  fi
  if ((PURGE_DATA && SHARED)); then              # Docker stays for the others: only what is the platform's goes
    for v in "${volumes[@]}"; do docker volume rm "$v" >/dev/null || LEFT+=("volume $v"); done
    mapfile -t -O "${#images[@]}" images < <(docker image ls --no-trunc --format '{{.Repository}}|{{.ID}}' \
      | awk -F'|' '$1 ~ /^127\.0\.0\.1:5000\// {print $2}' | sort -u)
    for i in "${images[@]}"; do docker image rm -f "$i" >/dev/null 2>&1 || true; done
  fi
  survey
  for n in "${names[@]}"; do LEFT+=("container $n"); done
elif [[ $DOCKER == stopped ]]; then
  LEFT+=("the containers: Docker does not answer. systemctl start docker, then run host/uninstall.sh again")
fi

# ------------------------------------------------------------------------------------------------------------ files
# A directory that is a disk of its own (often /var/lib/docker) cannot go, only what is on it. rm said "busy" there and the
# script ended in the middle, without a word on what was left.
wipe() {
  local d
  for d in "$@"; do
    [[ -e $d || -L $d ]] || continue
    if ! mountpoint -q "$d"; then rm -rf "$d" 2>/dev/null || LEFT+=("$d: $(du -sh "$d" 2>/dev/null | cut -f1), a disk is mounted in it or something still uses it")
    else
      find "$d" -xdev -mindepth 1 -not -path "$d/lost+found*" -delete 2>/dev/null || true
      [[ -z $(find "$d" -xdev -mindepth 1 -not -path "$d/lost+found*" -print -quit) ]] || LEFT+=("what is on the disk at $d")
    fi
  done
}
rm -rf "$R"/etc/systemd/system/paas-*            # every kind of unit, and the .d directories beside them
rm -f "$R"/etc/systemd/system/docker.service.d/paas-secrets.conf "$R"/etc/systemd/system/docker.service.d/paas-disk.conf \
  "$R"/etc/systemd/system/containerd.service.d/paas-disk.conf "$R"/etc/tmpfiles.d/paas-edge.conf \
  "$R"/etc/systemd/journald.conf.d/paas.conf "$R"/etc/apt/apt.conf.d/52paas-unattended-upgrades \
  "$R/etc/sudoers.d/$PRODUCT_ID" "$R"/etc/sudoers.d/paas "$R"/etc/needrestart/conf.d/paas.conf
rmdir "$R"/etc/needrestart/conf.d "$R"/etc/needrestart 2>/dev/null || true      # where needrestart is not installed they were made for that file
for link in /usr/local/sbin/pctl /usr/local/sbin/paas-console-front /usr/local/sbin/paas-routewatch \
            /usr/local/sbin/paas-intake /usr/local/sbin/paas-metrics-export /usr/local/sbin/paas-logrelay /usr/local/sbin/paas-names \
            /usr/local/sbin/paas-ports; do rm -f "$R$link"; done
rm -rf "$R/usr/local/lib/$PRODUCT_ID" "$R/usr/local/share/$PRODUCT_ID" "$R"/usr/local/lib/paas     # the last: programs out of images
if [[ -f $R/etc/apparmor.d/paas-build ]]; then   # container builds (pctl build setup)
  apparmor_parser -R "$R/etc/apparmor.d/paas-build" 2>/dev/null || true; rm -f "$R/etc/apparmor.d/paas-build"
fi
# the keys of other servers that may start something here (`pctl standby accept`, `pctl build accept`, `pctl servers accept`): their lines, and no other
AK=$R/root/.ssh/authorized_keys THEIRS='^restrict,.* paas-(standby|standby-told|build-for|servers)[[:space:]]*$'
if [[ -f $AK ]] && grep -qE "$THEIRS" "$AK"; then
  keep=$(grep -vE "$THEIRS" "$AK" || true); printf '%s' "${keep:+$keep$'\n'}" > "$AK"
fi
systemctl daemon-reload; systemctl reset-failed 'paas-*' >/dev/null 2>&1 || true; systemctl restart systemd-journald
[[ $DOCKER == stopped ]] || rm -rf "$R"/run/paas "$R"/run/paas-*     # opened secrets and sockets, on tmpfs
if ((PURGE_DOCKER && SHARED)); then
  say "kept Docker$( ((!PURGE_DATA)) || printf ' and /var/lib/docker'): other containers or volumes use it"
elif ((PURGE_DOCKER)); then
  say "removing Docker CE"
  # the packages stop it themselves, except where a policy-rc.d forbids it: a new installation could not start Docker then
  systemctl stop docker.socket docker.service containerd.service >/dev/null 2>&1 || true
  # only what is here: on a second run apt no longer knows these names, and their absence was said to be a failure
  mapfile -t packages < <(dpkg-query -W -f '${Package} ${db:Status-Status}\n' docker-ce docker-ce-cli containerd.io \
    docker-compose-plugin docker-buildx-plugin 2>/dev/null | awk '$2 != "not-installed" {print $1}')
  if ((!${#packages[@]})) || apt-get -o DPkg::Lock::Timeout=300 purge -y "${packages[@]}" >/dev/null; then
    # Docker leaves its own bridge behind, with a route: until a restart a new installation found its addresses taken
    if ip link show docker0 >/dev/null 2>&1; then
      ip link delete docker0 || LEFT+=("Docker's network bridge (ip link delete docker0)")
    fi
  else LEFT+=("the Docker packages (apt-get purge docker-ce)"); fi
  rm -f "$R"/etc/apt/sources.list.d/docker.sources "$R"/etc/docker/daemon.json
  # an entry of the owner's own may name the key, and without it apt refuses that repository
  grep -qsF /etc/apt/keyrings/docker.asc "$R"/etc/apt/sources.list "$R"/etc/apt/sources.list.d/*.* || rm -f "$R"/etc/apt/keyrings/docker.asc
fi
if ((PURGE_DATA)); then
  say "deleting /etc/paas, /var/lib/paas, /var/lib/paas-* and /var/log/paas-* (keys included)"
  # Every directory of the platform's own beside /var/lib/paas goes too (up to 0.22.0 the purge left root's copies
  # of /etc/paas in /var/lib/paas-upgrades, keys and secrets included, the state repository in /var/lib/paas-git, the
  # network-change records and the build worker's tree): certificates and the ACME account key, the intake's, the
  # standby's, the ledger's mirror
  wipe "$R"/var/lib/paas "$R"/etc/paas
  wipe "$R"/var/lib/paas-* "$R"/var/lib/private/paas-* "$R"/var/log/paas-*
  ((SHARED)) || wipe "$R"/var/lib/docker "$R"/var/lib/containerd
fi

if ((${#LEFT[@]})); then
  say "not finished. Still here:"; for x in "${LEFT[@]}"; do say "  - $x"; done; exit 1
fi
say "done. Host configuration snapshots, if any: /root/backups/"
((PURGE_DATA)) || say "to use the kept data again: install as before, then systemctl start paas-boot and what else the installer lists (docs/install.md, \"Remove\")"
