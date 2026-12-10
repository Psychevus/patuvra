# shellcheck shell=bash
# Sourced by install.sh, host/bootstrap.sh and host/preflight.sh: which systems the platform installs on, and the
# few things that differ between them. Prints nothing itself. Needs /etc/os-release sourced first.
#   os_supported   -> 0 on a supported system
#   os_label       -> "Ubuntu 24.04" / "Debian 12" / what was found
#   os_wanted      -> the sentence for a refusal
# Supported (docs/install.md, "Supported systems"): Ubuntu 24.04 LTS and Debian 12, on x86_64. Both use systemd
# 252 or later, nftables, cgroup v2 and apt; Docker comes from Docker's own repository for the system.
os_supported() {
  case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:24.04 | debian:12) return 0 ;;
  esac
  return 1
}
os_label() {
  case "${ID:-}" in
    ubuntu) echo "Ubuntu ${VERSION_ID:-?}" ;;
    debian) echo "Debian ${VERSION_ID:-?}" ;;
    *) echo "${ID:-unknown} ${VERSION_ID:-?}" ;;
  esac
}
os_wanted() { echo "Ubuntu 24.04 or Debian 12 is required (found $(os_label))"; }
# Docker's apt repository for this system (the same signing key serves both)
os_docker_repo() { echo "https://download.docker.com/linux/${ID}"; }
