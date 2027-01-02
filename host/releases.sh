# shellcheck shell=bash
# The installed program, one directory for each release (sourced by host/bootstrap.sh and host/upgrade.sh, with LIB set):
#
#   $LIB/releases/<version>-<id>/   pctl/ console/ templates/ host/ edge/ docs/ as in the repository, and MANIFEST: the
#                                   SHA-256 of every file. <id> is the first 12 digits of MANIFEST's own SHA-256
#   $LIB/current                    a link to the one that runs; every command in /usr/local/sbin starts through it
#   $LIB/tools/<name>-<version>/    the pinned programs that come from outside (host/tools.sh)
#
# A release is whole before anything points at it, and changing to another one is one rename. Up to 0.25 the installer
# wrote its modules one by one over the ones that ran: an upgrade that was cut off left half of each release, on which
# no pctl command worked, and after a power cut no app came up (UPG-01 of the reassessment of 0.25.0).
RELEASE_PARTS=(pctl console templates host edge docs install.sh release-signers LICENSE)
COMMANDS=(pctl paas-console-front paas-routewatch paas-intake paas-metrics-export paas-logrelay paas-names paas-ports)       # the links in /usr/local/sbin
SBIN=${PAAS_SBIN:-/usr/local/sbin}

release_files() { (cd "$1" && find . -type f ! -name MANIFEST ! -path '*/__pycache__/*' -print0 | LC_ALL=C sort -z); }

release_whole() {   # release_whole DIR: every file is there as its MANIFEST says, none besides, and the name fits it
  local d=$1
  [[ -d $d && ! -L $d && -f $d/MANIFEST ]] || return 1
  [[ $(basename "$d") == *-"$(sha256sum "$d/MANIFEST" | cut -c1-12)"* ]] || return 1
  (cd "$d" && sha256sum --quiet --strict -c MANIFEST) >/dev/null 2>&1 || return 1
  cmp -s <(release_files "$d" | xargs -0 -n1 printf '%s\n') <(cut -c67- "$d/MANIFEST")
}

stage_release() {   # stage_release SRC: the release in SRC as a directory of its own; prints its id. Nothing uses it yet
  local src=$1 new id version p parts=()
  if [[ $(dirname "$(readlink -f "$src")") == "$(readlink -f "$LIB")/releases" ]]; then basename "$(readlink -f "$src")"; return 0; fi
  version=$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$src/pctl/pctl.py" | head -1)
  [[ $version =~ ^[0-9A-Za-z.+-]{1,40}$ ]] || { echo "$src has no version" >&2; return 1; }
  for p in "${RELEASE_PARTS[@]}"; do [[ ! -e $src/$p ]] || parts+=("$p"); done
  if [[ -n $(cd "$src" && find "${parts[@]}" ! -type f ! -type d -print -quit) ]]; then
    echo "$src holds something that is neither a file nor a directory: it is no release" >&2; return 1
  fi
  (umask 022; mkdir -p "$LIB/releases") || return 1
  find "$LIB/releases" -mindepth 1 -maxdepth 1 -name '.new.*' -mmin +60 -exec rm -rf {} +          # a run that was cut off
  new=$(mktemp -d "$LIB/releases/.new.XXXXXX") || return 1
  if ! tar -C "$src" --exclude=__pycache__ --exclude=docs/images -cf - "${parts[@]}" | tar -C "$new" --no-same-owner -xf - \
     || ! chmod -R u=rwX,go=rX "$new"; then
    rm -rf "$new"; echo "the release in $src could not be copied to $LIB/releases (is the disk full?)" >&2; return 1
  fi
  release_files "$new" | (cd "$new" && xargs -0 sha256sum) > "$new/MANIFEST" && chmod 0644 "$new/MANIFEST" || { rm -rf "$new"; return 1; }
  id=$version-$(sha256sum "$new/MANIFEST" | cut -c1-12)
  if [[ -e $LIB/releases/$id ]] && release_whole "$LIB/releases/$id"; then rm -rf "$new"; echo "$id"; return 0; fi
  # The modules' bytecode, root's, readable by the unprivileged commands; checked-hash: Python compares each cached file
  # with its source's hash before using it, so nothing ever runs from stale bytecode, whatever the times say
  (umask 022; python3 -I -m compileall -q -l --invalidation-mode checked-hash "$new/pctl" >/dev/null) \
    || echo "the modules' bytecode was not written: every start compiles them (more memory and CPU)" >&2
  [[ ! -e $LIB/releases/$id ]] || id=$id.$(date +%s)          # the one there is damaged: it may be what runs, so it stays aside
  if ! sync -f "$new/MANIFEST" || ! mv -T "$new" "$LIB/releases/$id"; then rm -rf "$new"; return 1; fi
  echo "$id"
}

current_release() { local t; t=$(readlink "$LIB/current" 2>/dev/null) && [[ $t == releases/* ]] && echo "${t#releases/}"; }

point() {   # point TARGET LINK: LINK names TARGET, in one step; 1 when it did already
  [[ $(readlink "$2" 2>/dev/null) != "$1" ]] || return 1
  rm -f "$2.new"; ln -s "$1" "$2.new" && mv -Tf "$2.new" "$2"
}

use_release() {   # use_release ID: from now on every command starts from it; prints what changed
  local c changed=()
  [[ -f $LIB/releases/$1/pctl/entry.py ]] || { echo "$LIB/releases/$1 is no release" >&2; return 1; }
  if [[ -e $LIB/current && ! -L $LIB/current ]]; then echo "$LIB/current is not a link" >&2; return 1; fi
  touch -c "$LIB/releases/$1"                                                                # when it was last changed to
  ! point "releases/$1" "$LIB/current" || changed+=("$1 runs")
  for c in "${COMMANDS[@]}"; do ! point "$LIB/current/pctl/entry.py" "$SBIN/$c" || changed+=("$c"); done
  sync -f "$LIB/current" 2>/dev/null || true
  ((${#changed[@]} == 0)) || (IFS=,; echo "${changed[*]}" | sed 's/,/, /g')
}

forget_releases() {   # forget_releases [N]: only the one that runs and the N used last before it stay, and nothing of the
  local keep=${1:-2} cur id share=$2       # layout 0.25 and older had (modules in $LIB itself, assets in SHARE)
  cur=$(current_release) || return 0
  while IFS= read -r id; do
    [[ $id == "$cur" ]] && continue
    ((keep-- > 0)) || rm -rf "${LIB:?}/releases/$id" "${PAAS_RUN:-/run/paas}/cache/"*-"$id.json"      # with what it had found (pctl/readmodels.py)
  done < <(find "$LIB/releases" -mindepth 1 -maxdepth 1 -type d ! -name '.*' -printf '%T@ %f\n' | sort -rn | cut -d' ' -f2-)
  [[ $(readlink -f "$SBIN/pctl") == "$(readlink -f "$LIB/releases/$cur")/"* ]] || return 0
  rm -f "$LIB"/*.py "$LIB"/*.ps1 "$LIB/maintenance.sh"; rm -rf "$LIB/__pycache__" "${share:?}/console" "${share:?}/templates"
}
