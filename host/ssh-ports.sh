# shellcheck shell=bash
# Sourced by install.sh, host/bootstrap.sh and host/preflight.sh: the TCP ports SSH really uses on this host, so
# the firewall, the checks and the audit follow a server whose SSH is not on 22. Prints nothing itself.
#   ssh_ports        -> "22" or "2222 22" (ssh.socket's listeners when socket-activated, else `sshd -T`)
#   ufw_allows PORT  -> 0 when an active ufw lets that TCP port in (a "PORT/tcp" rule, or "OpenSSH" for 22)
ssh_ports() {
  local p=""
  if systemctl is-active -q ssh.socket 2>/dev/null; then      # Ubuntu 24.04 default: systemd holds the listener
    p=$(systemctl show ssh.socket -p Listen --value 2>/dev/null | grep -oE ':[0-9]+ ' | tr -d ': ')
  fi
  [[ -n $p ]] || p=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }')
  p=$(printf '%s\n' $p | grep -E '^[0-9]+$' | sort -un | tr '\n' ' ')
  p=${p% }
  echo "${p:-22}"
}
ufw_allows() {
  local port=$1 alt=""
  [[ $port == 22 ]] && alt="|OpenSSH"
  ufw status 2>/dev/null | grep -qE "^(${port}(/tcp)?${alt})[[:space:]]+ALLOW"
}
listening_on() { ss -Htln 2>/dev/null | awk '{ print $4 }' | grep -qE "[:.]$1\$"; }
