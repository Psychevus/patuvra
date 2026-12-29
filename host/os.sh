# shellcheck shell=bash
# Sourced by install.sh, host/bootstrap.sh and host/preflight.sh: which systems the platform installs on, and the
# few things that differ between them. Prints nothing itself. Needs /etc/os-release sourced first.
#   os_supported   -> 0 on a supported system
#   os_label       -> "Ubuntu 24.04" / "Debian 12" / what was found
#   os_wanted      -> the sentence for a refusal
#   apt_idle N     -> 0 as soon as nobody holds the locks of apt and dpkg, for N seconds at most; then it prints who does
#   apt_get ...    -> apt-get, once whoever is at it has ended: the system's own daily update may begin at any moment
# Supported (docs/install.md, "Supported systems"): Ubuntu 24.04 LTS and Debian 12, on x86_64. Both use systemd
# 252 or later, nftables, cgroup v2 and apt; Docker comes from Docker's own repository for the system.
# Every script begins with the same two lines (export LC_ALL=...), so that it does the same for whoever calls it. Programs answer in the caller's language:
# on a server that speaks German a firewall that is on was called off (R14-322). `su` on Debian leaves root without the sbin directories: sshd, ufw and
# visudo were not found, and what the installer said of them was false. Under a umask of 077 the services cannot read what is installed, and with a CDPATH
# `cd` prints where it went (R14-323). A shell that names another Docker, a rootless or a remote one, had the scripts look at that one (R14-329)
# `pctl` goes by the groups of the account behind sudo (pctl/roles.py). One whose right to sudo is a line in /etc/sudoers.d, as on Google Cloud or on
# GitHub's runners, is in none of them, and an installation by it ended half way. Whoever may start these scripts with sudo may do all that they do: what
# they call is then root's own doing, and the account hears how it gets its role (R14-366)
# git reads nothing for root in a checkout that is not root's, unless sudo says whose it is: an upgrade goes on in a unit of its own, or at the next boot, where
# nobody says so. From a checkout that its owner had cloned it ended with "nothing was changed". Whoever starts it from there runs its programs as root (R14-368)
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
# These are fcntl locks, of which flock(1) sees nothing: the check before an installation asked it, said "package manager idle" in the middle of an
# update, and the installation ended at its first package (R14-321). DPkg::Lock::Timeout is for dpkg's two locks only, not for the one of apt's lists
APT_LOCKS=${APT_LOCKS:-/var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock}
apt_idle() {
  # shellcheck disable=SC2086  # one word for each file
  python3 -I -c 'import fcntl, struct, sys, time
end = time.monotonic() + float(sys.argv[1])
def holder():
    for path in sys.argv[2:]:
        try:
            with open(path, "rb") as f:
                kind, _, _, _, pid = struct.unpack("hhqqi4x", fcntl.fcntl(f, fcntl.F_GETLK, struct.pack("hhqqi4x", fcntl.F_RDLCK, 0, 0, 0, 0)))
            if kind != fcntl.F_UNLCK:
                try:
                    with open(f"/proc/{pid}/comm") as f:
                        return f"{f.read().strip()} (process {pid})"
                except OSError:
                    return f"process {pid}"
        except OSError:
            pass
while who := holder():
    if time.monotonic() >= end:
        sys.exit(print(who) or 1)
    time.sleep(1)' "$1" $APT_LOCKS
}
apt_get() {
  local rc who
  for _ in 1 2 3; do
    who=$(apt_idle 0) || { echo "waiting for $who, which has the package manager" >&2; apt_idle 600 >/dev/null || true; }
    rc=0; apt-get -o DPkg::Lock::Timeout=60 "$@" || rc=$?
    ((rc)) && ! apt_idle 0 >/dev/null || break      # somebody came in between: once more
  done
  return "$rc"
}
