# shellcheck shell=bash
# Sourced by install.sh, host/bootstrap.sh and host/preflight.sh: the TCP ports SSH really uses on this host, so
# the firewall, the checks and the audit follow a server whose SSH is not on 22. Prints nothing itself.
#   ssh_ports        -> "22" or "2222 22" (ssh.socket's listeners when socket-activated, else `sshd -T`)
#   ufw_closes       -> "80/tcp (nginx), 443/tcp (nginx)": what else answers from outside while ufw is off, and no rule of ufw's lets in
#   ufw_allows PORT  -> 0 when an active ufw lets that TCP port in: by itself, in a range or a list, with a profile ("OpenSSH"), for a few
#                       addresses, or on one interface ("tailscale0")
#   ssh_forwards     -> 0 when SSH hands a port of this server on to whoever comes with the account that is here (`ssh -L`), as Bridge needs it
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
ssh_forwards() {
  ! grep -qE '^(allowtcpforwarding (no|remote)|disableforwarding yes)$' <<<"$(sshd -T -C "user=${SUDO_USER:-root},host=check,addr=203.0.113.1" 2>/dev/null)"
}
ufw_allows() {
  ufw status verbose 2>/dev/null | python3 -I "$(dirname "${BASH_SOURCE[0]}")/../pctl/ufwrules.py" "$1"
}
ufw_closes() {
  # shellcheck disable=SC2046  # one word for each port
  ss -Htulnp 2>/dev/null | python3 -I "$(dirname "${BASH_SOURCE[0]}")/../pctl/ufwrules.py" closes /etc/ufw $(ssh_ports)
}
listening_on() { grep -qE "[:.]$1\$" <<<"$(ss -Htln 2>/dev/null | awk '{ print $4 }')"; }
