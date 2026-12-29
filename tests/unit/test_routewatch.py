"""The watcher that brings a route up to date within a second of what happens to a container (pctl/routewatch.py, paas-routes.service): what
it asks Docker for, and that a burst of events is one refresh. Docker's event stream is a stand-in on a socket here."""
import json
import socketserver
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import routewatch  # noqa: E402

OURS = {"paas.managed": "true", "name": "shop-production-aaaaaaaaaaaa-web-2"}


def event(kind: str, action: str, attrs: dict) -> dict:
    return {"Type": kind, "Action": action, "Actor": {"Attributes": attrs}}


class Watch(unittest.TestCase):
    def session(self, *bursts: list[dict]) -> tuple[dict, list[str]]:
        """(the filters it asked with, why it refreshed each time) of one session in which Docker sends these events and then goes away."""
        asked = {}

        class Docker(socketserver.StreamRequestHandler):
            def handle(self):
                path = self.rfile.readline().decode().split()[1]
                while self.rfile.readline().strip():
                    pass
                asked.update(json.loads(urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["filters"][0]))
                self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                for burst in bursts:
                    self.wfile.write(b"".join(json.dumps(e).encode() + b"\n" for e in burst))
                    self.wfile.flush()
                    threading.Event().wait(0.25)
        with tempfile.TemporaryDirectory() as t:
            sock = str(Path(t) / "docker.sock")
            with socketserver.UnixStreamServer(sock, Docker) as srv:
                th = threading.Thread(target=srv.handle_request, daemon=True)
                th.start()
                with mock.patch.object(routewatch, "DOCKER_SOCK", sock), mock.patch.object(routewatch, "DEBOUNCE", 0.1), \
                        mock.patch.object(routewatch, "refresh") as refresh, self.assertRaises(ConnectionError):
                    routewatch.watch_once()
                th.join(5)
        return asked, [c.args[0] for c in refresh.call_args_list]

    def test_a_health_check_that_turns_is_asked_for(self):
        """A copy that hangs is left out, and taken back, as soon as Docker says so and not with the watchdog's next pass (R14-248).
        `health_status` alone: Docker compares this one by its beginning, the event is "health_status: unhealthy"."""
        asked, why = self.session([event("container", "health_status: unhealthy", OURS)])
        self.assertEqual(set(asked["event"]), {"start", "restart", "connect", "disconnect", "health_status"})
        self.assertEqual(why, ["event stream (re)connected", "container health_status: unhealthy"])

    def test_the_network_of_a_data_service_is_asked_for(self):
        """The fence between its apps goes by their addresses in it (svcfence.py)."""
        _, why = self.session([event("network", "connect", {"name": "paas-svc-db", "container": "x"})], [event("network", "connect", {"name": "shop_default", "container": "x"})])
        self.assertEqual(why, ["event stream (re)connected", "network connect"])

    def test_a_burst_is_one_refresh_and_what_is_not_ours_is_none(self):
        net = {"name": "paas.shop.production", "container": "x"}
        _, why = self.session([event("network", "disconnect", net), event("network", "connect", net), event("container", "start", OURS)],
                              [event("container", "start", {"name": "somebody-elses"}), event("network", "connect", {"name": "bridge"})],
                              [event("container", "restart", OURS)])
        self.assertEqual(why, ["event stream (re)connected", "network disconnect", "container restart"])


if __name__ == "__main__":
    unittest.main()
