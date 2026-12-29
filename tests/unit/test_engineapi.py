"""The timers' questions to Docker over its socket (pctl/engineapi.py): the bytes the command prints, or None.

What the real daemon and the real command say was compared in the lab (release/evidence/): here a small daemon on a
socket of its own shows each way in which the answer has to be "ask the command"."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import dockerask  # noqa: E402
import engineapi  # noqa: E402
import pctl  # noqa: E402

A, B = "a" * 64, "b" * 64


def container(cid, name, **state):
    return {"Id": cid, "Name": "/" + name, "State": {"Running": True, "Status": "running", **state}, "Mounts": [{"Destination": "/data"},
            {"Destination": "/etc/x"}], "NetworkSettings": {"Networks": {"paas.shop": {"IPAddress": "172.30.0.2"}}}}


class Daemon:
    """One HTTP/1.1 connection at a time, kept open between requests; `answers`: path -> (status, body) or bytes to send."""

    def __init__(self, path, answers):
        self.path, self.answers, self.asked, self.connections = path, answers, [], 0
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(4)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            with c, c.makefile("rb") as f:
                while line := f.readline():
                    target = line.split()[1].decode()
                    while f.readline().strip():
                        pass
                    self.asked.append(target)
                    got = self.answers.get(target.split("?")[0], (404, {"message": "No such container"}))
                    if got == "silent":
                        f.read(1)                       # until the other end gives up
                        break
                    if isinstance(got, bytes):
                        c.sendall(got)
                        break
                    body = json.dumps(got[1]).encode()
                    c.sendall(b"HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (got[0], len(body)) + body)

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        self.thread.join(5)


class Case(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.answers = {"/containers/json": (200, [{"Id": A}, {"Id": B}]), "/version": (200, {"Version": "29.1.0"}),
                        f"/containers/{A}/json": (200, container(A, "shop-web-1")),
                        f"/containers/{B}/json": (200, container(B, "shop-db-1", Running=False, Health={"Status": "starting"})),
                        "/containers/shop-web-1/json": (200, container(A, "shop-web-1"))}
        self.daemon = Daemon(self.d / "docker.sock", self.answers)
        self.addCleanup(self.daemon.close)
        engineapi._socket.cache_clear()
        self.addCleanup(engineapi._socket.cache_clear)
        for x in (mock.patch.object(engineapi.shutil, "which", lambda name, path=None: "/usr/bin/docker"),
                  mock.patch.dict(os.environ, {"DOCKER_HOST": f"unix://{self.d}/docker.sock"})):
            x.start()
            self.addCleanup(x.stop)

    def ask(self, *words, limit=5.0):
        r = engineapi.answer(["docker", *words], limit)
        return r and r.stdout


class WhatTheCommandPrints(Case):
    def test_ps(self):
        for words, query in ((("ps", "-q", "--no-trunc"), {}), (("ps", "-aq", "--no-trunc"), {"all": ["1"]}),
                             (("ps", "-q", "--no-trunc", "-a", "--filter", "label=paas.app=shop", "--filter", "label=paas.job"),
                              {"all": ["1"], "filters": ['{"label": ["paas.app=shop", "paas.job"]}']})):
            with self.subTest(words):
                self.assertEqual(self.ask(*words), f"{A}\n{B}\n")
                self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(self.daemon.asked[-1]).query), query)
        self.answers["/containers/json"] = (200, [])
        self.assertEqual(self.ask("ps", "-q", "--no-trunc"), "")

    def test_inspect(self):
        self.assertEqual(json.loads(self.ask("inspect", A, B)), [self.answers[f"/containers/{x}/json"][1] for x in (A, B)])
        self.assertEqual(self.daemon.connections, 1)                    # one connection for all of them
        self.assertEqual(json.loads(self.ask("inspect", "--type", "container", "shop-web-1"))[0]["Id"], A)

    def test_the_formats(self):
        nets = '{"paas.shop":{"IPAddress":"172.30.0.2"}}'
        for form, said in (("{{.State.Running}}", "true\nfalse\n"), ("{{range .Mounts}}{{.Destination}} {{end}}", "/data /etc/x \n" * 2),
                           ("{{.Name}} {{json .NetworkSettings.Networks}}", f"/shop-web-1 {nets}\n/shop-db-1 {nets}\n")):
            with self.subTest(form):
                self.assertEqual(self.ask("inspect", "-f", form, A, B), said)
        self.assertEqual(self.ask("inspect", "--format", "{{.State.Health.Status}}", B), "starting\n")

    def test_networks(self):
        self.answers["/networks"] = 200, [{"Name": "paas.shop.production", "Labels": {"paas.env": "production"}}, {"Name": "none", "Labels": {}}, {"Name": "x", "Labels": None}]
        self.assertEqual(self.ask(*engineapi.NETWORKS[1:]), "paas.shop.production\tproduction\nnone\t\nx\t\n")
        self.answers["/networks"] = 200, []
        self.assertEqual(self.ask(*engineapi.NETWORKS[1:]), "", "a daemon that has lost them (dockerdown.renew)")
        self.answers["/networks"] = 500, {"message": "no"}
        self.assertIsNone(self.ask(*engineapi.NETWORKS[1:]))

    def test_version(self):
        self.assertEqual(self.ask("version", "--format", "{{.Server.Version}}"), "29.1.0\n")

    def test_run_asks_here_first_and_the_caller_does_not_know(self):
        with mock.patch.object(pctl.subprocess, "run", side_effect=AssertionError("a process")):
            self.assertEqual([c["Name"] for c in pctl.containers(["paas.managed=true"])], ["/shop-web-1", "/shop-db-1"])
            self.assertTrue(pctl.container_running("shop-web-1"))
            self.assertEqual(pctl.docker_answers(), (True, ""))


class AskTheCommand(Case):
    def test_other_forms(self):
        for words in (("ps", "-q"), ("ps", "--no-trunc", "-a"), ("ps", "-q", "--no-trunc", "--filter", "volume=x"), ("ps", "-q", "--no-trunc", "-s"),
                      ("ps", "-q", "--no-trunc", "--filter"), ("ps", "-q", "--no-trunc", "--filter", "label=a\nb"),
                      ("inspect", "--type", "volume", "x"), ("inspect", "-f", "{{.Id}}", A), ("inspect", "-f", "{{.State.Running}}"),
                      ("inspect", "-s", A), ("inspect", "../../version"), ("inspect", "a/b"), ("version", "--format", "{{.Client.Version}}"),
                      ("version", "-f", "x"), ("rm", "-f", A), ("network", "ls"), ("start", A)):
            with self.subTest(words):
                self.assertIsNone(self.ask(*words))
        self.assertEqual(self.daemon.asked, [], "nothing was sent for a form that is not known")

    def test_what_is_not_there_is_said_by_the_command(self):
        self.assertIsNone(self.ask("inspect", A, "gone"))
        self.assertIsNone(self.ask("inspect", "-f", "{{.State.Health.Status}}", A), "no health check: a template error")

    def test_answers_that_are_none(self):
        for got in ((500, {"message": "x"}), (403, {"message": "refused by the guard"}), (200, {"no": "list"}), (200, [{}]), (200, None),
                    b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n[", b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n[", b"garbage\r\n\r\n", b""):
            with self.subTest(got=got):
                self.answers["/containers/json"] = got
                self.assertIsNone(self.ask("ps", "-q", "--no-trunc"))

    def test_a_daemon_that_refuses_the_connection(self):
        with mock.patch.dict(os.environ, {"DOCKER_HOST": f"unix://{self.d}/other.sock"}):
            self.assertIsNone(self.ask("ps", "-q", "--no-trunc"))

    def test_another_docker_or_another_daemon(self):
        cfg = self.d / "config.json"
        for env, config, asked in (({"DOCKER_HOST": "tcp://203.0.113.5:2376"}, None, None), ({"DOCKER_HOST": "ssh://x.test"}, None, None),
                                   ({"DOCKER_CONTEXT": "other"}, None, None), ({}, {"currentContext": "other"}, None),
                                   ({"DOCKER_CONTEXT": "default"}, {"currentContext": "other"}, engineapi.SOCKET), ({}, "[", None), ({}, [], None),
                                   ({}, None, engineapi.SOCKET), ({}, {"currentContext": "default"}, engineapi.SOCKET),
                                   ({}, {"auths": {}}, engineapi.SOCKET), ({"DOCKER_HOST": "unix:///run/x.sock"}, "[", "/run/x.sock")):
            with self.subTest(env=env, config=config):
                cfg.unlink(missing_ok=True)
                if config is not None:
                    cfg.write_text(config if isinstance(config, str) else json.dumps(config))
                engineapi._socket.cache_clear()
                self.assertEqual(engineapi._socket(env.get("DOCKER_HOST", ""), env.get("DOCKER_CONTEXT", ""), "/usr/bin", str(self.d)), asked)
        engineapi._socket.cache_clear()
        with mock.patch.object(engineapi.shutil, "which", lambda name, path=None: "/tmp/fake/docker"):
            self.assertIsNone(self.ask("ps", "-q", "--no-trunc"))

    def test_run_falls_back(self):
        self.answers["/containers/json"] = (500, {})
        done = subprocess.CompletedProcess([], 0, "x\n", "")
        with mock.patch.object(pctl.subprocess, "run", return_value=done) as real:
            self.assertEqual(pctl.run(["docker", "ps", "-q", "--no-trunc"]).stdout, "x\n")
        self.assertEqual(real.call_count, 1)

    def test_what_a_socket_cannot_be_given_goes_to_the_command(self):
        """An environment, something to read or bytes back: the caller asked for the command, and gets it."""
        cmd = ["docker", "ps", "-q", "--no-trunc"]
        for given in ({"env": {"DOCKER_HOST": "unix:///other.sock"}}, {"input": "x"}, {"binary": True}):
            done = subprocess.CompletedProcess(cmd, 0, "from the command", "")
            with self.subTest(given=given), mock.patch.object(pctl.subprocess, "run", return_value=done) as real:
                self.assertIs(pctl.run(cmd, **given), done)
                self.assertEqual(real.call_count, 1)


class Silence(Case):
    def test_no_answer_is_the_same_as_the_commands(self):
        self.answers["/containers/json"] = "silent"
        self.addCleanup(setattr, dockerask, "_silent", False)
        with mock.patch.object(pctl.subprocess, "run", side_effect=AssertionError("asked twice")), self.assertRaises(dockerask.Silent) as e:
            pctl.run(["docker", "ps", "-q", "--no-trunc"], timeout=0.2)
        self.assertEqual(str(e.exception), "Docker did not answer `docker ps -q` within 0.2 s")

    def test_the_time_is_for_all_of_them_together(self):
        self.answers[f"/containers/{B}/json"] = "silent"
        with self.assertRaises(subprocess.TimeoutExpired):
            self.ask("inspect", A, B, limit=0.3)


if __name__ == "__main__":
    unittest.main()
