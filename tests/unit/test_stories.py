"""Stories: deterministic narratives from events (pctl/intel.py stories)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import intel  # noqa: E402

R1, R2 = "1" * 64, "2" * 64


class Stories(unittest.TestCase):
    def test_readdress_after_restart_is_explained(self):
        s = intel.stories([{"ts": "2026-12-02T10:00:00Z", "event": "routes.refreshed",
                            "changes": ["hello/production: upstream 172.30.1.4:8080 -> 172.30.1.3:8080"]}])
        self.assertEqual(len(s), 1)
        self.assertEqual((s[0]["subject"], s[0]["tone"]), ("hello/production", "info"))
        self.assertIn("172.30.1.4 → 172.30.1.3", s[0]["text"])
        lost = intel.stories([{"ts": "2026-12-02T10:00:00Z", "event": "routes.refreshed",
                               "changes": ["hello/production: upstream 172.30.1.3:8080 -> hello-production-ab-web-1:8080"]}])
        self.assertEqual(lost[0]["tone"], "warn")

    def test_failed_release_says_users_were_not_affected(self):
        s = intel.stories([{"ts": "2026-12-02T10:00:00Z", "event": "deploy.failed", "app": "a", "env": "production",
                            "release": R2, "stage": "health"}])
        self.assertIn("previous release kept serving", s[0]["text"])

    def test_repeats_fold_and_order_is_newest_first(self):
        evs = [{"ts": f"2026-12-02T10:0{i}:00Z", "event": "audit.violation", "severity": "high", "kind": "public_port",
                "detail": "x"} for i in range(3)]
        evs.append({"ts": "2026-12-02T11:00:00Z", "event": "deploy.succeeded", "app": "a", "env": "production",
                    "release": R1, "seconds": 5, "risk": "low", "reason": "deploy"})
        s = intel.stories(evs)
        self.assertEqual([x["kind"] for x in s], ["deploy", "security"])
        self.assertEqual((s[1]["count"], len(s[1]["evidence"])), (3, 3))

    def test_boot_contract_is_narrated(self):
        ok = intel.stories([{"ts": "2026-12-02T16:49:40Z", "event": "host.booted", "apps": 3, "serving": 3,
                             "not_serving": [], "seconds_after_boot": 36.2}])[0]
        self.assertEqual((ok["tone"], ok["title"]), ("ok", "The server restarted"))
        self.assertIn("3 of 3 apps were serving again 36.2 s", ok["text"])
        bad = intel.stories([{"ts": "2026-12-02T16:49:40Z", "event": "host.booted", "apps": 3, "serving": 2,
                              "not_serving": ["a/production"], "seconds_after_boot": 90}])[0]
        self.assertEqual(bad["tone"], "bad")
        self.assertIn("a/production", bad["text"])

    def test_what_was_lost_and_what_brought_it_back(self):
        t = "2026-12-25T12:14:00Z"
        why = "Docker's directory /var/lib/docker has nothing of this server's data: /etc/fstab names a disk for /var/lib/docker, and it is not mounted"
        shop = {"app": "shop", "env": "production", "volume": "paas.shop.production.data"}
        for event, tone, subject, title, text in (
                ({"event": "host.docker_data_away", "error": why}, "bad", "platform", "Docker's data is not on this server", f"{why}. Nothing is started or deployed until it is."),
                ({"event": "host.docker_data_back", "since": t}, "ok", "platform", "Docker's data is on this server again", f"It was away since {t}. All of it is here."),
                ({"event": "host.docker_data_back", "since": t, "missing": 1}, "warn", "platform", "Docker's data is on this server again",
                 f"It was away since {t}. 1 volume of what serves did not come with it: pctl doctor."),
                ({"event": "volume.lost", **shop}, "bad", "shop/production", "shop/production began on an empty volume",
                 "The volume paas.shop.production.data was gone from this server, and no backup takes it."),
                ({"event": "recovery.images_back", "images": 3}, "ok", "platform", "Put images back from the backups",
                 "3 images that the releases here need had gone from this server's registry."),
                ({"event": "recovery.volume_new", **shop}, "warn", "shop/production", "Made a new, empty volume for shop/production",
                 "Its volume paas.shop.production.data was gone, and somebody said that nobody needs what was in it."),
                ({"event": "recovery.volume_back", "point": "rp-1", **shop}, "ok", "shop/production", "Put a volume of shop/production back from the backups",
                 "Its volume paas.shop.production.data was gone. It has the files of rp-1 now.")):
            with self.subTest(event["event"], missing=event.get("missing")):
                s, = intel.stories([{"ts": t, **event}])
                self.assertEqual((s["tone"], s["subject"], s["title"], s["text"]), (tone, subject, title, text))

    def test_switch_churn_is_one_story(self):
        evs = []
        for i in range(6):
            evs.append({"ts": f"2026-12-02T10:0{i}:00Z", "event": "deploy.succeeded", "app": "a", "env": "production",
                        "release": (R1 if i % 2 else R2), "seconds": 5, "risk": "low",
                        "reason": "rollback:console" if i % 2 else "deploy"})
        s = intel.stories(evs)
        self.assertEqual(len(s), 1)
        self.assertEqual(s[0]["title"], "a/production switched releases 6 times")
        self.assertIn("3 deploys and 3 rollbacks within 5 min", s[0]["text"])
        self.assertIn(R1[:8], s[0]["text"])                     # the newest switch is what is live
        self.assertEqual(len(s[0]["evidence"]), 6)

    def test_outside_in_watch_is_narrated(self):
        s = intel.stories([{"ts": "2026-12-02T17:32:12Z", "event": "external.down", "host": "www.example.org",
                            "problems": ["www.example.org answers HTTP 402: the hosting provider disabled this deployment"]}])[0]
        self.assertEqual((s["tone"], s["subject"]), ("bad", "www.example.org"))
        self.assertIn("HTTP 402", s["text"])

    def test_manual_boot_runs_are_not_called_restarts(self):
        s = intel.stories([{"ts": "2026-12-02T17:46:00Z", "event": "host.booted", "apps": 3, "serving": 3,
                            "not_serving": [], "seconds_after_boot": 3410.5}])[0]
        self.assertEqual(s["title"], "Recovery run (pctl boot)")
        s = intel.stories([{"ts": "2026-12-02T17:46:00Z", "event": "boot.rerun", "apps": 3, "serving": 3,
                            "not_serving": [], "seconds_after_command": 2.1}])[0]
        self.assertIn("2.1 s after the command", s["text"])

    def test_unknown_events_are_ignored(self):
        self.assertEqual(intel.stories([{"ts": "2026-12-02T10:00:00Z", "event": "console.session"}]), [])

    def test_ids_and_stages_are_told_in_words(self):
        ev = [{"ts": "2026-12-02T10:00:00Z", "event": "deploy.succeeded", "app": "shop", "env": "production", "release": R1,
               "reason": "rollback:confirmed:mcp:admin", "seconds": 4},
              {"ts": "2026-12-02T10:05:00Z", "event": "deploy.failed", "app": "shop", "env": "production", "release": R2,
               "stage": "health", "error": "timeout"},
              {"ts": "2026-12-02T10:10:00Z", "event": "action.confirmed", "app": "shop", "env": "production",
               "kind": "rollback", "requested_by": "mcp:admin"}]
        text = " | ".join(x["text"] for x in intel.stories(ev))
        self.assertIn("serving again after a rollback confirmed by admin over MCP;", text)
        self.assertIn("stopped at the health check", text)
        self.assertIn("Admin over MCP proposed a rollback", text)
        self.assertNotIn("mcp:", text)


if __name__ == "__main__":
    unittest.main()
