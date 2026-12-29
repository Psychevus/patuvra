"""What ufw lets in (pctl/ufwrules.py): read from what a real ufw 0.36.2 answered, for every form that a rule can have (R14-295)."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import exposure  # noqa: E402
import ingress  # noqa: E402
import ufwrules as u  # noqa: E402

HEAD = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
"""
SAID = HEAD + """Anywhere                   DENY IN     172.30.0.0/16              # containers -> host
22/tcp (OpenSSH)           ALLOW IN    Anywhere                  
8000:8100/tcp              ALLOW IN    Anywhere                  
80,443/tcp                 ALLOW IN    Anywhere                   # a note
6100,6200:6210/tcp         ALLOW IN    Anywhere                   # a note
53                         ALLOW IN    Anywhere                   # a note
137,138/udp (Files and Names) ALLOW IN    Anywhere                   # a note
7777/tcp (A Profile With A Rather Long Name) ALLOW IN    Anywhere                   # a note
Anywhere                   ALLOW IN    10.0.0.5                   # a note
5432/tcp                   ALLOW IN    10.0.0.5                   # a note
192.0.2.10 9443/tcp        ALLOW IN    Anywhere                   # a note
9000/tcp on wg0            ALLOW IN    Anywhere                   # a note
9001/tcp on eth0           ALLOW IN    Anywhere                   # a note
2222/tcp                   LIMIT IN    Anywhere                   # a note
67/udp                     ALLOW IN    68/udp                     # a note
22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)             
3000/tcp (v6)              ALLOW IN    Anywhere (v6)             

25/tcp                     ALLOW OUT   Anywhere                   # a note

8123/tcp on eth1           ALLOW FWD   Anywhere on eth0           # a note

"""


class Closes(unittest.TestCase):
    """What a server's owner serves, and what ufw shuts when the installer switches it on (R14-317). The lines are `ss -Htulnp`'s."""
    def closes(self, *sockets: str, kept: str = "") -> list[str]:
        return u.closes("\n".join(sockets), kept, {22, 2222})

    def test_what_others_reach_is_named_once(self):
        self.assertEqual(self.closes('tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=7,fd=6),("nginx",pid=8,fd=6))',
                                     'tcp LISTEN 0 511 [::]:80 [::]:* users:(("nginx",pid=7,fd=7))',
                                     'tcp   LISTEN 0      4096        *:9100  *:*    users:(("node_exporter",pid=9,fd=3))',
                                     'tcp LISTEN 0 244 10.0.0.5:5432 0.0.0.0:* users:(("postgres",pid=5,fd=3))',
                                     "udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*",
                                     'udp UNCONN 0 0 0.0.0.0:3478 0.0.0.0:* users:(("turnserver",pid=5,fd=3))'),
                         ["80/tcp (nginx)", "3478/udp (turnserver)", "5432/tcp (postgres)", "9100/tcp (node_exporter)", "51820/udp (the kernel: WireGuard, NFS)"])

    def test_what_nobody_outside_reaches_or_misses(self):
        self.assertEqual(self.closes('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))', "tcp LISTEN 0 128 [::]:2222 [::]:*",
                                     'tcp LISTEN 0 5 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=1,fd=3))', "tcp LISTEN 0 5 127.0.0.54:53 0.0.0.0:*", "tcp LISTEN 0 5 [::1]:25 [::]:*",
                                     'udp UNCONN 0 0 10.0.0.5%ens3:68 0.0.0.0:* users:(("systemd-network",pid=1,fd=3))',
                                     'tcp LISTEN 0 4096 0.0.0.0:5355 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=3))', "udp UNCONN 0 0 0.0.0.0:111 0.0.0.0:*",
                                     'tcp LISTEN 0 4096 0.0.0.0:41397 0.0.0.0:* users:(("rpc.statd",pid=1,fd=3))',
                                     'udp UNCONN 0 0 0.0.0.0:48211 0.0.0.0:* users:(("tailscaled",pid=1,fd=3))',         # a client's own end
                                     'tcp LISTEN 0 4096 0.0.0.0:8081 0.0.0.0:* users:(("docker-proxy",pid=1,fd=3))',        # Docker's do not come through ufw
                                     'udp UNCONN 0 0 0.0.0.0%virbr0:67 0.0.0.0:* users:(("dnsmasq",pid=1,fd=3))', "", "tcp LISTEN"), [])

    def test_a_rule_that_is_there_already_keeps_it_open(self):
        web, x = 'tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=7,fd=6))', 'tcp LISTEN 0 5 0.0.0.0:6003 0.0.0.0:* users:(("Xvnc",pid=7,fd=6))'
        for rule in ("allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in", "allow any 443 0.0.0.0/0 any 0.0.0.0/0 in", "limit tcp 443 0.0.0.0/0 any 0.0.0.0/0 in comment=ff",
                     "allow tcp 443 0.0.0.0/0 any 203.0.113.0/24 in_ens3", "allow_log tcp 443 ::/0 any ::/0 in"):
            self.assertEqual(self.closes(web, kept=f"*filter\n### tuple ### {rule}\n-A ufw-user-input -j ACCEPT\n"), [], rule)
        for rule in ("deny tcp 443 0.0.0.0/0 any 0.0.0.0/0 in", "allow udp 443 0.0.0.0/0 any 0.0.0.0/0 in", "allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 out",
                     "allow any any 0.0.0.0/0 any 10.0.0.0/8 in", "allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in"):
            self.assertEqual(self.closes(web, kept=f"### tuple ### {rule}\n"), ["443/tcp (nginx)"], rule)
        self.assertEqual(self.closes(web, x, kept="### tuple ### allow tcp 6000:6007 0.0.0.0/0 any 0.0.0.0/0 in\n"), ["443/tcp (nginx)"])

    def test_as_the_installer_asks(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "user.rules").write_text("### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n")
            said = subprocess.run([sys.executable, "-I", u.__file__, "closes", d, "22"], capture_output=True, text=True,
                                  input="".join(f'tcp LISTEN 0 5 0.0.0.0:{n} 0.0.0.0:* users:(("nginx",pid=7,fd=6))\n' for n in (22, 80, 443, 8443)))
            self.assertEqual((said.returncode, said.stdout), (0, "443/tcp (nginx), 8443/tcp (nginx)\n"))
            said = subprocess.run([sys.executable, "-I", u.__file__, "closes", f"{d}/none", "22"], capture_output=True, text=True, input="")
            self.assertEqual((said.returncode, said.stdout), (0, "\n"))


class Told(unittest.TestCase):
    def test_a_port_that_is_open_comes_with_what_to_do(self):
        """The finding named the port, and `pctl audit` as the next step, which says the same once more (R14-317)."""
        import intel

        def said(severity: str, kind: str = "exposed_socket") -> list[str]:
            return intel._audit({"findings": [{"severity": severity, "kind": kind, "detail": "tcp 0.0.0.0:80"}]})[0]["observations"]
        self.assertEqual(said("high")[0], "tcp 0.0.0.0:80")
        self.assertIn("allowed_public_ports (/etc/paas/platform.toml)", said("high")[1])
        self.assertEqual((said("low"), said("high", "public_port")), (["tcp 0.0.0.0:80"], ["tcp 0.0.0.0:80"]))


class LetsIn(unittest.TestCase):
    def test_every_form_of_a_rule(self):
        said = u.read(SAID)
        self.assertEqual((said["active"], said["default"], len(said["rules"])), (True, "deny", 19))
        for proto, port, inside in (("tcp", 22, True), ("tcp", 8000, True), ("tcp", 8081, True), ("tcp", 8100, True), ("tcp", 8101, False), ("udp", 8081, False),
                                    ("tcp", 80, True), ("tcp", 443, True), ("tcp", 6100, True), ("tcp", 6150, False), ("tcp", 6205, True), ("tcp", 53, True),
                                    ("udp", 53, True), ("udp", 138, True), ("tcp", 138, False), ("tcp", 7777, True), ("tcp", 5432, True), ("tcp", 9443, True),
                                    ("tcp", 9000, False), ("tcp", 9001, True), ("tcp", 2222, True), ("udp", 67, True), ("tcp", 25, False), ("tcp", 8123, False),
                                    ("tcp", 10000, False)):       # 9000: through the tunnel only; 10000: one address may do everything, the internet may not
            self.assertEqual(u.lets_in(said, proto, port, "4"), inside, (proto, port))
        self.assertEqual([u.lets_in(said, "tcp", 3000, f) for f in ("4", "6", "46")], [False, True, True])
        self.assertTrue(u.lets_in(said, "tcp", 22, "6"))

    def test_the_first_rule_about_a_port_decides(self):
        rule = "{:<26} {:<12}{:<26}\n".format
        def ask(*rules, default="deny"):
            return u.lets_in(u.read(HEAD.replace("deny (incoming)", f"{default} (incoming)") + "".join(rule(*r) for r in rules)), "tcp", 8081, "4")
        self.assertFalse(ask(("8081/tcp", "DENY IN", "Anywhere"), ("8000:8100/tcp", "ALLOW IN", "Anywhere")))
        self.assertTrue(ask(("8000:8100/tcp", "ALLOW IN", "Anywhere"), ("8081/tcp", "DENY IN", "Anywhere")))
        for some in (("8081/tcp", "DENY IN", "10.0.0.5"), ("8081/tcp on eth1", "DENY IN", "Anywhere"), ("192.0.2.10 8081/tcp", "REJECT IN", "Anywhere")):
            self.assertTrue(ask(some, ("8081", "ALLOW IN", "Anywhere")), some)                      # closed for some, open to the others
        self.assertFalse(ask(("Anywhere", "REJECT IN", "Anywhere"), ("8081", "ALLOW IN", "Anywhere")))
        for all_ports in ("Anywhere", "Anywhere/tcp", "Anywhere on eth0", "192.0.2.10", "192.0.2.10/tcp"):
            self.assertTrue(ask((all_ports, "ALLOW IN", "Anywhere")), all_ports)
        self.assertFalse(ask(("Anywhere/udp", "ALLOW IN", "Anywhere/udp")))
        self.assertTrue(ask(default="allow"))                                                      # `ufw default allow incoming`
        self.assertFalse(ask(("8081/tcp", "DENY IN", "Anywhere"), default="allow"))

    def test_the_short_form_and_no_answer(self):
        said = u.read("Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
                      "OpenSSH                    ALLOW       Anywhere                  \n443/tcp                    ALLOW       Anywhere                  \n")
        self.assertEqual([u.lets_in(said, "tcp", p) for p in (22, 443)], [False, True])            # a profile without its ports says nothing
        self.assertEqual(u.read(""), {"active": False, "default": "deny", "rules": []})

    def test_who_asks_gets_the_ports_of_profiles(self):
        self.assertEqual(ingress.ufw_facts(SAID), {"active": True, "open": [80, 443]})
        ss = {"-tlnp": 'LISTEN 0 5 0.0.0.0:8081 0.0.0.0:* users:(("python3",pid=9,fd=3))\nLISTEN 0 5 0.0.0.0:9000 0.0.0.0:* users:(("x",pid=8,fd=3))\n'
                       'LISTEN 0 5 127.0.0.1:8082 0.0.0.0:* users:(("x",pid=8,fd=4))\nLISTEN 0 5 *:22 *:* users:(("sshd",pid=1,fd=4))\n',
              "-ulnp": 'UNCONN 0 0 *:41234 *:* users:(("cloudflared",pid=5,fd=3))\nUNCONN 0 0 0.0.0.0:138 0.0.0.0:* users:(("nmbd",pid=6,fd=3))\n'}
        p = SimpleNamespace(run=lambda cmd, **kw: SimpleNamespace(stdout=ss[cmd[2]]))
        with mock.patch.object(exposure, "managed_public", return_value=set()), mock.patch.object(exposure, "managed_private", return_value=set()):
            found = {f["detail"]: f["severity"] for f in exposure.sockets(p, SimpleNamespace(p={"allowed_public_ports": [22]}), u.read(SAID), True)}
        self.assertEqual(found, {"tcp 0.0.0.0:8081": "high", "tcp 0.0.0.0:9000 (bound on all interfaces, blocked by ufw)": "low", "udp 0.0.0.0:138": "high"})

    def test_ssh_that_is_open_for_some(self):
        """Its owner closed it to the internet: a rule for everybody beside theirs opened it again, and without one no upgrade went ahead (R14-319)."""
        rule = "{:<26} {:<12}{:<26}\n".format
        def ask(*rules, port=22, default="deny"):
            return u.lets_some_in(u.read(HEAD.replace("deny (incoming)", f"{default} (incoming)") + "".join(rule(*r) for r in rules)), port)
        for to, action, frm in (("Anywhere on tailscale0", "ALLOW IN", "Anywhere"), ("22/tcp on wg0", "ALLOW IN", "Anywhere"), ("22/tcp", "ALLOW IN", "203.0.113.7"),
                                ("20:30/tcp", "LIMIT IN", "203.0.113.0/24"), ("Anywhere", "ALLOW IN", "10.0.0.5"), ("22/tcp (OpenSSH)", "ALLOW IN", "Anywhere"),
                                ("22/tcp (v6)", "ALLOW IN", "2001:db8::/32 (v6)"), ("192.0.2.10 22/tcp", "ALLOW IN", "Anywhere"), ("22 on eth0", "ALLOW IN", "Anywhere")):
            self.assertTrue(ask((to, action, frm)), (to, frm))
        for to, action, frm in (("Anywhere on docker0", "ALLOW IN", "Anywhere"), ("22/tcp on lo", "ALLOW IN", "Anywhere"), ("22/udp", "ALLOW IN", "Anywhere"),
                                ("2222/tcp", "ALLOW IN", "Anywhere"), ("22/tcp", "DENY IN", "203.0.113.7"), ("22/tcp", "ALLOW OUT", "Anywhere"), ("OpenSSH-Alt", "ALLOW IN", "Anywhere")):
            self.assertFalse(ask((to, action, frm)), (to, frm))
        inside = ("Anywhere on tailscale0", "ALLOW IN", "Anywhere")
        self.assertFalse(ask(("22/tcp", "DENY IN", "Anywhere"), inside), "the first rule about it decides")
        self.assertTrue(ask(inside, ("22/tcp", "DENY IN", "Anywhere")))
        self.assertTrue(ask(("22/tcp", "DENY IN", "203.0.113.7"), inside), "closed for one address, open over the network")
        self.assertTrue(ask(default="allow"))
        self.assertFalse(ask(("22/tcp", "DENY IN", "Anywhere"), ("22/tcp (v6)", "DENY IN", "Anywhere (v6)"), default="allow"))

    def test_the_installer_asks_in_the_same_way(self):
        """The preflight refused a server whose firewall lets SSH in with a list of ports, and each upgrade does the preflight's checks."""
        with tempfile.TemporaryDirectory() as d:
            said, ufw = Path(d, "said"), Path(d, "ufw")
            ufw.write_text(f'#!/bin/sh\n[ "$*" = "status verbose" ] && cat {said}\n')
            ufw.chmod(0o755)
            ask = f'set -euo pipefail; . {Path(__file__).resolve().parents[2]}/host/ssh-ports.sh; for p in 22 2222 8022; do ufw_allows $p && echo $p; done; true'
            for text, inside in ((SAID, "22 2222 8022"), (HEAD + "22,80,8000:8100/tcp        ALLOW IN    Anywhere\n", "22 8022"), (HEAD, ""), ("Status: inactive\n", ""),
                                 (HEAD + "Anywhere on tailscale0     ALLOW IN    Anywhere\n", "22 2222 8022")):
                said.write_text(text)
                r = subprocess.run(["bash", "-c", ask], env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"}, capture_output=True, text=True, timeout=60)
                self.assertEqual((r.stdout.split(), r.stderr), (inside.split(), ""), text[-60:])


if __name__ == "__main__":
    unittest.main()
