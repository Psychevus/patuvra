"""What a failed deploy says about its cause (pctl/diagnose.py): the app's own words first, a pattern's guess second and
with how sure it is (OPX-4, OPX-8, OPX-23). The texts are what the engines, runtimes and clients print."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import diagnose  # noqa: E402
import intel  # noqa: E402
import reach  # noqa: E402

COMPOSE = "Container shop-production-abc-web-1  Error\ndependency failed to start: container shop-web-1 is unhealthy"


def record(logs="", error=COMPOSE, stage="health", **kw):
    return {"result": "failed", "release": "a" * 64, "stage": stage, "logs": logs, "error": error, **kw}


def of(rec, port=8080):
    return diagnose.of_record(rec, "shop", "production", port)


class AppsOwnWords(unittest.TestCase):
    def test_a_sentence_no_pattern_knows_is_the_title(self):
        got = of(record("web-1  | starting\nweb-1  | integration data breaks v1.37.0\nweb-1  | \n"))
        self.assertEqual(got["own"], "integration data breaks v1.37.0")
        self.assertIn("the app said: integration data breaks v1.37.0", got["title"])
        self.assertEqual(got["confidence"], "low")
        self.assertIn("not known", got["explanation"])

    def test_frames_colours_and_prefixes_are_left_out(self):
        logs = ("web-1  | \x1b[31mTypeError: Cannot read properties of undefined (reading 'url')\x1b[0m\n"
                "web-1  |     at start (/app/server.js:10:5)\nweb-1  |     at Module._compile (node:internal)\nweb-1  | }\n")
        self.assertEqual(diagnose.own_words(logs), "TypeError: Cannot read properties of undefined (reading 'url')")

    def test_a_log_without_a_complaint_gives_its_end(self):
        self.assertEqual(diagnose.own_words("web-1 | one\nweb-1 | two\nweb-1 | two\nweb-1 | three"), "two / three")
        self.assertEqual(diagnose.own_words(""), "")
        self.assertEqual(diagnose.own_words(None), "")

    def test_a_program_that_was_started_six_times_says_it_once(self):
        said = "".join(f"web-1 | 2026-12-25 04:01:{10 + i} [Note] started\nweb-1 | 2026-12-25 04:01:{10 + i} [ERROR] no password option\nweb-1 | You need to specify one\n"
                       "web-1 | something else failed\n" for i in range(6))
        self.assertEqual(diagnose.own_words(said), "2026-12-25 04:01:15 [ERROR] no password option / something else failed")
        one = "web-1 | cannot read the settings\n" + "".join(f"web-1 | 2026-12-25 04:01:{10 + i} [ERROR] no password option\n" for i in range(6))
        self.assertEqual(diagnose.own_words(one), "cannot read the settings / 2026-12-25 04:01:15 [ERROR] no password option")

    RUBY = ("app-1  | bundler: failed to load command: puma (/usr/local/bundle/bin/puma)\n"
            "app-1  | /app/config/dotenv.rb:44:in 'IO.write': Permission denied @ rb_sysopen - /data/docuseal/docuseal.env (Errno::EACCES)\n"
            + "".join(f"app-1  | \tfrom /usr/local/bundle/gems/bundler-4.0.3/lib/bundler/vendor/thor/lib/thor/base.rb:{i}:in 'Bundler::Thor::Base#start'\n" for i in range(38)))
    NODE = ("app-1  | Error: EACCES: permission denied, open '/app/tsconfig.paths.json'\napp-1  |     at Object.open (node:fs:561:18)\napp-1  |   errno: -13,\n"
            "app-1  |   code: 'EACCES',\napp-1  |   syscall: 'open',\napp-1  |   path: '/app/tsconfig.paths.json'\napp-1  | }\n")

    def test_the_message_above_a_long_stack(self):
        """Ruby prints the stack below the message, longer than what the record keeps: "the app said: :in 'Puma::CLI#initialize'" (DocuSeal)."""
        ended = "container shop-production-5be91662630f-app-1 exited (1) 6 times, and nothing else of the app was missing"
        kept = diagnose.kept(self.RUBY * 3 + "db-1  | LOG:  ready\n" * 9, ended)
        self.assertLessEqual(len(kept), 2000)
        self.assertTrue(all(x.startswith(("app-1  | ", "db-1  | ", "...")) for x in kept.splitlines()), kept)
        got = of(record(kept, ended))
        self.assertEqual((got["class"], got["own"]), ("permission", "bundler: failed to load command: puma (/usr/local/bundle/bin/puma) / "
                         "/app/config/dotenv.rb:44:in 'IO.write': Permission denied @ rb_sysopen - /data/docuseal/docuseal.env (Errno::EACCES)"))
        self.assertEqual(diagnose.own_words(self.NODE), "Error: EACCES: permission denied, open '/app/tsconfig.paths.json'")
        one = "x" * 5000
        self.assertEqual(diagnose.kept(one, ""), one[-2000:])
        self.assertEqual(diagnose.kept("error " + one, "")[:12], "error xxxxxx")

    def test_a_long_line_and_a_long_log_are_bounded(self):
        self.assertLessEqual(len(diagnose.own_words("error " + "x" * 9999)), 300)
        self.assertLessEqual(len(diagnose.own_words("\n".join(f"error {i} " + "y" * 500 for i in range(5000)))), 620)


class WhoseWords(unittest.TestCase):
    """Compose gives the logs of all services together. A web that ended was explained with what its database had said in passing (R14-272)."""
    ENDED = "container shop-production-5be91662630f-web-1 exited (111) 6 times, and nothing else of the app was missing"
    DB = ('db-1   | 2026-12-25 03:44:37.941 UTC [7] LOG:  could not create IPv6 socket for address "::": Address family not supported by protocol\n'
          "db-1   | 2026-12-25 03:44:37.951 UTC [7] LOG:  database system is ready to accept connections\n"
          'db-1   | 2026-12-25 03:44:42.100 UTC [61] FATAL:  role "root" does not exist\n')
    WEB = "web-1  | s6-svscan: fatal: unable to open .s6-svscan/lock: Permission denied\n"

    def test_the_one_that_ended_says_why(self):
        for logs in (self.WEB + self.DB, self.DB + self.WEB):
            got = of(record(logs, self.ENDED))
            self.assertEqual((got["own"], got["class"]), ("s6-svscan: fatal: unable to open .s6-svscan/lock: Permission denied", "starts_as_root"))
            self.assertNotIn("IPv6", got["evidence"] + got["title"])
        for nothing in (self.DB + "web-1  | \n", self.DB):
            got = of(record(nothing, self.ENDED))
            self.assertEqual((got["class"], got["own"], got["title"]), ("crash", "", "Process exited during startup"), "nor is it said of an app that said nothing")

    def test_which_lines_are_its_own(self):
        logs = "web-1 | a\napp-web-1 | b\nweb-2 | c\nmigrate-1 | d\nno prefix"
        for error, want in (("container shop-production-5be91662630f-web-1 is unhealthy", ["web-1 | a"]),
                            ("container shop-production-5be91662630f-app-web-1 is unhealthy; container shop-production-5be91662630f-web-2 exited once", ["app-web-1 | b", "web-2 | c"]),
                            ('service "migrate" didn\'t complete successfully: exit 7', ["migrate-1 | d"]), ("container web-2 is unhealthy", ["web-2 | c"]),
                            ("container shop-production-5be91662630f-other-1 is unhealthy", []), ('service ""', []), ("", []), (None, [])):
            theirs, others = diagnose.spoke(logs, error)
            self.assertEqual(theirs, want, error)
            self.assertEqual(sorted(theirs + others), sorted(logs.splitlines()))
        self.assertEqual(diagnose.spoke(None, "x"), ([], []))

    def test_what_is_written_down_ends_with_them(self):
        """2,000 characters of the record were the end of what all of them had said: the database's, often."""
        logs = self.WEB + "db-1   | LOG:  checkpoint complete\n" * 200
        kept = diagnose.kept(logs, self.ENDED)
        self.assertLessEqual(len(kept), 2000)
        self.assertTrue(kept.endswith(self.WEB.strip()))
        self.assertEqual(of(record(kept, self.ENDED))["class"], "starts_as_root")
        self.assertEqual(diagnose.kept("a\nb", ""), "a\nb")

    def test_a_port_that_nobody_listens_on(self):
        """The web's own check had passed: a sentence about the health check sent the owner to the wrong setting (R15-61)."""
        got = of(record(error="ports.mqtt: nothing in broker takes a connection on port 1883 (production-broker-1: connection refused)", stage="health"))
        self.assertIn("a port that its paas.toml gives to others", got["title"])
        self.assertEqual(got["confidence"], "high")
        self.assertTrue(any("`service` and `to`" in a for a in got["actions"]))

    def test_a_release_that_the_proxy_did_not_get_an_answer_from(self):
        """The error names no container then, and the record says which service serves the web."""
        logs = 'web-1  | Error: no such table: settings\ndb-1   | {"t":{"$date":"2026-12-25"},"s":"I",  "c":"NETWORK","msg":"connection refused"}\n'
        got = of(record(logs, "proxy verification failed (status=500)", stage="proxy-verify", service="web"))
        self.assertEqual((got["own"], got["class"]), ("Error: no such table: settings", "health_answer"))

    def test_what_calls_itself_no_complaint_is_none(self):
        """PostgreSQL's LOG, MongoDB's "s":"I"."""
        for line in ('2026-12-25 03:44:37 UTC [7] LOG:  could not create IPv6 socket for address "::": Address family not supported by protocol',
                     '{"t":{"$date":"2026-12-25T03:52:34.625+00:00"},"s":"I",  "c":"NETWORK",  "id":51800,"msg":"failed"}', "INFO: cache is missing"):
            self.assertEqual(diagnose.own_words(f"db-1 | Error: real\ndb-1 | {line}"), "Error: real")
        self.assertIn("FATAL", diagnose.own_words(self.DB))
        self.assertIn('"s":"E"', diagnose.own_words('db-1 | {"t":1,"s":"E","msg":"failed"}\ndb-1 | ready'))


class KnownToThePlatform(unittest.TestCase):
    def test_one_that_was_taken_back_has_a_known_cause(self):
        """`pctl explain` said "unclassified, no known pattern" of what the platform itself had measured or a person had decided."""
        for error, said in {
            "regression against the previous release: 5xx rate 9.0% (9 of 100) vs 0.0%": "did worse than the release before it",
            "objective broken: 5xx rate 5.0% (10 of 200) above the objective 1.00%": "the app's own objective",
            "the canary's containers are not healthy": "stopped being healthy",
            "superseded by release aaaaaaaaaaaa": "for another release",
            "stopped by root": "by a person",
        }.items():
            got = of({"result": "failed", "release": "a" * 64, "stage": "canary", "error": error, "canary": []})
            self.assertEqual((got["class"], got["title"], got["evidence"], got["confidence"]),
                             ("canary", "Its canary was taken back", error, "high"))
            self.assertIn(said, got["explanation"])
            self.assertIn("pctl logs shop production -n 200 --release aaaaaaaaaaaa", got["actions"])

    def test_an_init_that_has_to_be_the_first_process(self):
        got = of(record("app-1  | s6-overlay-suexec: fatal: can only run as pid 1\n", "container shop-production-5be91662630f-app-1 exited (100) 6 times"))
        self.assertEqual((got["class"], got["confidence"], got["actions"]), ("own_init", "high", ["Write  init: false  at this service in apps/shop/compose.yaml"]))
        got = of(record("web-1  | [WARN  tini (7)] Tini is not running as PID 1 and isn't registered as a child subreaper.\nweb-1  | Error: cannot find module 'x'\n"))
        self.assertEqual(got["class"], "missing_part", "tini only warns")

    def test_a_release_that_nobody_gets_through_to(self):
        """R14-251: healthy inside and without an answer through the proxy was "unknown, no known pattern", also for the commonest mistake of all."""
        ran, asks = "its containers run, and ", "proxy verification failed (status="
        for error, cls, sure, said, first in (
                (f"{asks}0: {ran}nothing takes a connection at the port that the proxy asks for (port 3000))", "not_listening", "high", "port 3000", "0.0.0.0"),
                (f"the edge does not reach the canary (status=502: {ran}nothing takes a connection at the port that the proxy asks for (port 80))", "not_listening",
                 "high", "port 80:", "0.0.0.0"),
                (f"{asks}0: {ran}nothing takes a connection at the port that the proxy asks for (port 3000; inside listens 127.0.0.1:3000))", "not_listening",
                 "high", "at 127.0.0.1:3000, which is for itself only", "0.0.0.0, port 3000"),
                (f"{asks}0: {ran}nothing takes a connection at the port that the proxy asks for (port 3000; inside listens *:8080, *:9229))", "not_listening",
                 "high", "at *:8080, *:9229, which is another port", "Correct port in apps/shop/paas.toml"),
                (f"{asks}0: {ran}nothing takes a connection at the port that the proxy asks for (port 3000; inside listens [::]:3000, *:9229))", "not_listening",
                 "high", "takes IPv6 alone", "0.0.0.0, port 3000"),
                (f"{asks}0: {reach.SAID['stuck']} (port 3000))", "stuck", "high", "listens at the right port", "health check in apps/shop/compose.yaml"),
                (f"{asks}0: {ran}what the proxy sends to them does not arrive (port 3000))", "not_reached", "high", "not the release's fault", "pctl doctor"),
                (f"{asks}404)", "health_answer", "high", "health_path of apps/shop/paas.toml", "Name a path that the app has"),
                (f"{asks}0)", "health_slow", "high", "no answer within five seconds", "should not wait for a database"),
                (f"{asks}500)", "health_answer", "high", "content with the answer.", "pctl logs shop production"),
                (f"{asks}503)", "health_answer", "high", "waited for until wait_timeout", "raise wait_timeout in apps/shop/paas.toml"),
                (f"{asks}502)", "health_answer", "high", "what is behind it does not answer", "raise wait_timeout"),
                (f"{asks}200)", "unknown", "low", "", "pctl logs")):
            with self.subTest(error):
                got = of(record("web-1  | listening on 127.0.0.1:3000", error, "proxy-verify"))
                self.assertEqual((got["class"], got["confidence"], got["own"]), (cls, sure, "listening on 127.0.0.1:3000"))
                self.assertIn(said, got["explanation"])
                self.assertIn(first, got["actions"][0])
        for status in ("404", "504"):
            self.assertIn(status, of(record("", f"{asks}{status})", "proxy-verify"))["title"])
        self.assertEqual(diagnose.FORWARDED, reach.RULES)

    def test_one_that_the_server_could_not_prepare(self):
        """Nothing of the app has run yet: "unclassified, no known pattern matched" was said of the platform's own sentence."""
        got = of(record("", "Docker's own rules are gone from this server's firewall (filter): nothing is deployed until the watchdog has brought them back",
                        "prepare"))
        self.assertEqual((got["class"], got["confidence"]), ("firewall", "high"))
        self.assertIn("tried again by itself", got["explanation"])
        why = "binding to unknown service 'db1' (create it first: pctl service create)"
        got = of(record("", why, "prepare"))
        self.assertEqual((got["class"], got["title"], got["confidence"], got["actions"]),
                         ("not_prepared", why, "medium", ["pctl deploy shop production  (tries it again now)"]))
        self.assertIn("nothing of it was started", got["explanation"])
        self.assertEqual(of(record("", "write /var/lib/paas/x: no space left on device", "prepare"))["class"], "disk_full")
        self.assertEqual(of(record("", why, "health"))["class"], "unknown")

    def test_an_apps_own_folder_in_memory_that_is_full(self):
        """Ollama unpacks its libraries into /tmp, where 64 MB fit (R14-287)."""
        ollama = "web-1  | Error: extract binaries: write /tmp/ollama38/runners/cuda_v11/libcublasLt.so.11: no space left on device"
        for said, free, title, sure in (
                (ollama, None, "The app's /tmp is full", "high"), (ollama, 5 << 20, "The app's /tmp is full", "high"),
                ("web-1  | Error: ENOSPC: no space left on device, open '/tmp/a.zip'", None, "The app's /tmp is full", "high"),
                ("web-1  | OSError: [Errno 28] No space left on device: '/dev/shm/x'", None, "The app's /dev/shm is full", "high"),
                ("web-1  | java.io.IOException: No space left on device", 52 << 30, "One of the app's folders in memory is full", "medium")):
            got = of({**record(said), **({"disk_free": free} if free is not None else {})})
            self.assertEqual((got["class"], got["title"], got["confidence"]), ("memory_full", title, sure), said)
        self.assertIn("The server's disk had 56 GB free.", got["explanation"])
        self.assertIn('apps/shop/compose.yaml: tmpfs: ["/tmp:size=512m"]', got["actions"][0])
        self.assertIn('["/dev/shm:size=512m"]', of(record("web-1  | write /dev/shm/x: no space left on device"))["actions"][0])
        # and the server's disk, when that is what is full or nobody can tell
        for rec in (record("web-1  | java.io.IOException: No space left on device"), {**record("web-1  | IOException: No space left on device"), "disk_free": 900 << 20},
                    record("web-1  | write /data/tmp/x: no space left on device"), record("web-1  | open /srv/tmp: ENOSPC"),
                    record("web-1  | reading /tmp/in\nweb-1  | write /data/x: no space left on device"),
                    record("", "write /tmp/pctl-x: no space left on device", "prepare")):
            self.assertEqual(of(rec)["class"], "disk_full", rec)
        self.assertEqual([diagnose.no_room(x) for x in ("a: No space left on device", "ENOSPC: x", "there is space", "xENOSPCx")], [True, True, False, False])

    def test_a_release_command_that_was_cut_off(self):
        for stage, error in (("recovery", "interrupted after its release command (started); the previous release serves on a database that "
                                          "command may have changed (unknown)"),
                             ("release", "release command stopped part way (exit 137); held for a person")):
            got = of(record("migrating 4 of 9\n", error, stage))
            self.assertEqual((got["class"], got["title"], got["own"]), ("release_command", "Its release command was cut off", "migrating 4 of 9"))
            self.assertTrue(any("release-step rerun shop production" in a for a in got["actions"]))
        failed = of(record("relation users does not exist\n", "release command failed (exit 1)", "release"))
        self.assertNotEqual(failed["class"], "release_command")                      # it came to its end: its own words say why

    def test_an_address_that_sqlalchemy_does_not_take(self):
        """Every app that binds a database of this server with it, until its binding says how the address begins (R14-361)."""
        said = "sqlalchemy.exc.NoSuchModuleError: Can't load plugin: sqlalchemy.dialects:postgres"
        for rec in (record(error=f"release command exited 1: {said}", stage="release"), record(error="unhealthy", stage="health", logs=f"web-1 | {said}")):
            got = of(rec)
            self.assertEqual(got["class"], "address_scheme")
            self.assertIn('scheme = "postgresql"', got["actions"][0])
        self.assertNotEqual(of(record(error=f"release command exited 1: {said}ql.asyncpg", stage="release"))["class"], "address_scheme")

    def test_a_release_command_whose_program_is_not_in_the_image(self):
        """What Docker's init, busybox, dash, bash and npm say of it (R14-356)."""
        for said, name in (("[FATAL tini (7)] exec prisma failed: No such file or directory", "`prisma`"), ("sh: exec: line 0: prisma: not found", "`prisma`"), ("sh: 1: exec: tsx: not found", "`tsx`"),
                           ("sh: 1: drizzle-kit: not found", "`drizzle-kit`"), ("bash: line 1: ./migrate.sh: command not found", "`./migrate.sh`"), ("", "program")):
            got = of(record(error=f"release command exited 127: {said}", stage="release"))
            self.assertEqual((got["class"], got["title"], got["confidence"]), ("release_program", f"The image has no {name}, which its release command starts", "high"), said)
            self.assertTrue(any("pctl build status shop" in a for a in got["actions"]))
        for said in ("release command exited 1: P3009: migrate found failed migrations", "release command exited 1: sh: x: not found"):
            self.assertNotEqual(of(record(error=said, stage="release"))["class"], "release_program")


class Dependencies(unittest.TestCase):
    """A database that is down is not "the app does not listen on its port"."""

    def test_named_by_every_client(self):
        for text, at in {
            'psycopg.OperationalError: connection to server at "db" (10.1.2.3), port 5432 failed: Connection refused': "db:5432",
            'connection to server at "db.internal", port 5432 failed: Connection refused': "db.internal:5432",
            "Error: connect ECONNREFUSED 10.1.2.3:5432": "10.1.2.3:5432",
            "Error: connect ETIMEDOUT 10.1.2.3:6379": "10.1.2.3:6379",
            "panic: dial tcp 10.1.2.3:5432: connect: connection refused": "10.1.2.3:5432",
            "Error: getaddrinfo ENOTFOUND db.internal": "db.internal",
            'could not translate host name "db" to address: Name or service not known': "db",
            "requests.exceptions.ConnectionError: HTTPConnectionPool(host='api', port=9000): Max retries exceeded": "api:9000",
        }.items():
            with self.subTest(text):
                got = of(record(f"web-1  | {text}"))
                self.assertEqual(got["class"], "dependency", got)
                self.assertIn(at, got["title"])

    def test_the_container_itself_on_another_port(self):
        got = of(record("Error: connect ECONNREFUSED 127.0.0.1:5432"))
        self.assertEqual(got["class"], "dependency")
        self.assertIn("the container itself", got["explanation"])

    def test_its_own_port_is_the_app_not_listening(self):
        got = of(record("", error="health: dial tcp 127.0.0.1:8080: connect: connection refused"))
        self.assertEqual(got["class"], "not_listening")

    def test_a_password_in_an_address_is_not_the_host(self):
        got = of(record("could not connect to postgres://app:secret@db:5432/app: connection refused"))
        self.assertIn("db:5432", got["title"])
        self.assertNotIn("secret", got["title"])

    def test_a_registry_that_does_not_answer_is_not_a_dependency_of_the_app(self):
        rec = {"result": "failed", "release": "a" * 64, "stage": "pull",
               "error": "Get https://ghcr.io/v2/: dial tcp 203.0.113.7:443: i/o timeout"}
        self.assertEqual(of(rec)["class"], "registry_unreachable")


class Classes(unittest.TestCase):
    def test_what_each_text_means(self):
        for want, rec in {
            "disk_full": record("OSError: [Errno 28] No space left on device"),
            "no_user_range": record("", stage="start", error="failed to create shim task: OCI runtime create failed: runc create failed: unable to start container "
                                    "process: runc init error(s): nsexec-1[14]: failed to unshare user namespace: No space left on device; nsexec-0[10]: failed"),
            "missing_part": record("Error: Cannot find module 'express'"),
            "readonly_fs": record("Error: EROFS: read-only file system, open '/app/x'"),
            "permission": record("Error: EACCES: permission denied, mkdir '/data'"),
            "oom": record("", error="container web exited (137)"),
            "own_memory": record("Aborting due to java.lang.OutOfMemoryError: Java heap space"),
            "policy": {"result": "blocked", "release": "a" * 64, "reasons": ["privileged is not allowed"]},
            "registry_auth": record("", stage="pull", error="unauthorized: authentication required"),
            "registry_stalled": record("", stage="pull", error="registry.example/x@sha256:ab: it did not arrive within 15 minutes"),
        }.items():
            with self.subTest(want):
                got = of(rec)
                self.assertEqual(got["class"], want, got)
                self.assertNotIn("{app}", " ".join(got["actions"]))

    def test_a_program_that_ran_out_of_what_it_allows_itself(self):
        """R14-291: Metabase in a container of 1500 MB took 375 of them for its data, and ended. Node.js says "out of memory" of its own limit too."""
        for said in ("java.lang.OutOfMemoryError: GC overhead limit exceeded", "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory",
                     "FATAL ERROR: Ineffective mark-compacts near heap limit Allocation failed - JavaScript heap out of memory"):
            got = of(record(f"web-1  | {said}\n", error="container shop-web-1 exited (134)"))
            self.assertEqual(got["class"], "own_memory", said)
            self.assertIn("MaxRAMPercentage", " ".join(got["actions"]))
        self.assertEqual(of(record("web-1  | java.lang.OutOfMemoryError: unable to create native thread\n", error="container shop-web-1 exited (1)"))["class"], "crash")
        self.assertEqual(of(record("web-1  | Out of memory\n", error="container shop-web-1 exited (137)"))["class"], "oom")

    def test_what_java_says_when_its_memory_is_full(self):
        """The end of Metabase's log as it was: a box of comments and a warning stand below the one line that says it."""
        log = ("web-1  | 2026-12-25 06:39:14,624 ERROR middleware.log :: HEAD /api/health 503 1139ms (0 DB calls)\n"
               "web-1  | Aborting due to java.lang.OutOfMemoryError: Java heap space\nweb-1  | #\n"
               "web-1  | # A fatal error has been detected by the Java Runtime Environment:\nweb-1  | #\n"
               "web-1  | #  Internal Error (debug.cpp:289), pid=7, tid=97\nweb-1  | #  fatal error: OutOfMemory encountered: Java heap space\nweb-1  | #\n"
               "web-1  | # An error report file with more information is saved as:\nweb-1  | # /tmp/hs_err_pid7.log\n"
               "web-1  | [161.349s][warning][os] Loading hsdis library failed\n")
        self.assertTrue(diagnose.own_words(log).endswith(" / Aborting due to java.lang.OutOfMemoryError: Java heap space"), diagnose.own_words(log))
        self.assertEqual(diagnose.own_words(log.split("\n", 1)[1]), "Aborting due to java.lang.OutOfMemoryError: Java heap space")
        self.assertEqual(of(record(log, error="container shop-web-1 exited 2 times"))["class"], "own_memory")

    def test_what_could_be_anything_is_said_with_little_confidence(self):
        """An app that said `integration data breaks v1.37.0` was told "with high confidence" what it was: each verdict says how sure it is, and the two
        that fit any failure are never sure."""
        for text, sure in (("Error: Cannot find module 'express'", {"high", "medium"}), ("Traceback (most recent call last):\n  boom", {"low"}), ("connect ECONNREFUSED 10.0.0.1:5432", {"high", "medium"})):
            got = of(record(text))
            self.assertIn(got["confidence"], sure, got)
        unsure = {c for c, _, sure, *_ in diagnose.FAILURE_CLASSES if diagnose.classify_failure("", stage="") and sure == "low"}
        self.assertLessEqual(set(diagnose.GENERIC[:2]), unsure)
        self.assertEqual({sure for _, _, sure, *_ in diagnose.FAILURE_CLASSES} - {"high", "medium", "low"}, set())

    def test_a_record_with_nothing_in_it(self):
        for rec in ({}, {"result": "failed"}, {"stage": None, "logs": None, "error": None}):
            self.assertEqual(of(rec)["class"], "unknown")

    def test_the_old_name_still_answers(self):
        self.assertEqual(intel.classify_failure("Error: Cannot find module 'express'", "shop", "production")["class"], "missing_part")


class TheHealthCheckItself(unittest.TestCase):
    """What Docker's health check said when it was asked last (rollout.asked_last), as the engines and programs print it."""

    def test_what_each_answer_means(self):
        for want, said in {
            "health_program": ('web: exit -1, OCI runtime exec failed: exec failed: unable to start container process: exec: "/bin/healthcheck": '
                               "stat /bin/healthcheck: no such file or directory: unknown",
                               'web: exit -1, OCI runtime exec failed: exec failed: unable to start container process: exec: "node": executable file '
                               "not found in $PATH: unknown", "web: exit 127, /bin/sh: 1: curl: not found"),
            "health_answer": ("web: exit 22, curl: (22) The requested URL returned error: 400",
                              "web: exit 1, wget: server returned error: HTTP/1.1 503 Service Unavailable",
                              "web: exit 1, urllib.error.HTTPError: HTTP Error 404: Not Found", "web: exit 8, 2026-12-23 18:00:00 ERROR 403: Forbidden.",
                              "web: exit 1, HTTP Error 500"),
            "health_slow": ("web: exit -1, Health check exceeded timeout (5s)", "web: exit 28, curl: (28) Operation timed out after 4001 milliseconds"),
            "not_listening": ("web: exit 1, wget: can't connect to remote host (127.0.0.1): Connection refused",
                              "web: exit 7, curl: (7) Failed to connect to 127.0.0.1 port 8080 after 0 ms: Connection refused"),
        }.items():
            for one in said:
                with self.subTest(one):
                    got = of(record("listening\n", health=one))
                    self.assertEqual(got["class"], want, got)
                    self.assertNotIn("{", got["title"] + got["explanation"] + " ".join(got["actions"]))

    def test_the_status_it_gave_is_named(self):
        got = of(record("", health="web: exit 22, curl: (22) The requested URL returned error: 400"))
        self.assertIn("with 400", got["title"])
        self.assertIn("ALLOWED_HOSTS", got["explanation"])
        self.assertIn("pctl logs shop production -n 200 --release aaaaaaaaaaaa", got["actions"])
        self.assertEqual((got["evidence"], got["confidence"]), ("web: exit 22, curl: (22) The requested URL returned error: 400", "high"))

    def test_another_port_is_named(self):
        """R14-285: pgAdmin's own file says port 80, and without root the program takes 8080. "Not listening on the expected port" named neither."""
        got = of(record("web-1  | started\n", health="web: exit 7, curl: (7) Failed to connect: Connection refused; its program listens at *:8080, not at port 80"))
        self.assertEqual((got["class"], got["title"]), ("not_listening", "The app listens at another port than 80"))
        self.assertIn("the program listens at *:8080", got["explanation"])
        self.assertIn("--port", " ".join(got["actions"]))
        self.assertNotIn("{", got["title"] + got["explanation"] + " ".join(got["actions"]))
        got = of(record("Error: Cannot find module 'express'", health="web: exit 7, curl: refused; its program listens at *:9464, not at port 80"))
        self.assertEqual(got["class"], "missing_part", "an app that says itself what is wrong")
        got = of(record("", health='web: exit 127, /bin/sh: 1: curl: not found; its program listens at *:8080, not at port 80'))
        self.assertEqual(got["class"], "health_program", "the check could not ask")

    def test_a_server_without_ipv6(self):
        for said in ("Error: listen EAFNOSUPPORT: address family not supported :::2368", "nginx: [emerg] socket() [::]:8080 failed (97: Address family not supported by protocol)",
                     "[Wed Dec 24 04:36:30 2025] Failed to listen on [::]:8080 (reason: Address family not supported by protocol)",
                     "[ERROR] connection to ('::', 8080) failed: [Errno 97] Address family not supported by protocol",
                     "[Errno 97] error while attempting to bind on address ('::', 8000, 0, 0): address family not supported by protocol",
                     "listen tcp6 [::]:8080: socket: address family not supported by protocol",
                     "RuntimeError: Address family not supported by protocol (os error 97)", "OSError: [Errno 97] Address family not supported by protocol",
                     "n8n's address '::' is not available. Please run n8n with a different address, provide correct address in the environment variables"):
            got = of(record(f"web-1  | {said}\n", error="container shop-web-1 exited (1)"))
            self.assertEqual(got["class"], "no_ipv6", said)
        self.assertNotEqual(of(record("web-1  | connect to [2606::1]:443: address family not supported by protocol; retrying\nweb-1  | Error: no config\n"))["class"], "no_ipv6")

    def test_an_app_that_ended_is_not_explained_by_nobody_listening(self):
        """The check of an app that crashed can only say that nobody is there; its own last words say why."""
        got = of(record("Error: Cannot find module 'express'", health="web: exit 7, curl: (7) Failed to connect: Connection refused"))
        self.assertEqual(got["class"], "missing_part")

    # what nginx's own start script says at every start with a read-only root and IPv6 (the release gate on Debian 12, 0.27 round 2)
    NGINX = ("web-1  | /docker-entrypoint.sh: Launching /docker-entrypoint.d/10-listen-on-ipv6-by-default.sh\n"
             "web-1  | 10-listen-on-ipv6-by-default.sh: info: can not modify /etc/nginx/conf.d/default.conf (read-only file system?)\n"
             "web-1  | /docker-entrypoint.sh: Configuration complete; ready for start up\n")
    NO_PROGRAM = ('web: exit -1, OCI runtime exec failed: exec failed: unable to start container process: exec: "/bin/healthcheck": '
                  "stat /bin/healthcheck: no such file or directory")

    def test_what_nginx_says_at_every_start_is_no_cause(self):
        for want, health in (("health_program", self.NO_PROGRAM), ("health_answer", "web: exit 1, wget: server returned error: HTTP/1.1 503"),
                             ("health_answer", "web: exit 1, wget: server returned error: HTTP/1.1 404 Not Found"), ("health_timeout", "")):
            with self.subTest(health):
                self.assertEqual(of(record(self.NGINX, health=health))["class"], want)
        emerg = 'web-1  | nginx: [emerg] mkdir() "/var/cache/nginx/client_temp" failed (30: Read-only file system)\n'
        for health in ("", "web: exit 1, wget: can't connect to remote host (127.0.0.1): Connection refused"):
            got = of(record(self.NGINX + emerg, health=health))
            self.assertEqual((got["class"], "client_temp" in got["evidence"]), ("readonly_fs", True), got)

    def test_a_line_that_calls_itself_information_is_no_cause(self):
        for line in ("INFO:root:cache off: Read-only file system", "2026-12-24 14:00:00,123 INFO  app: no cache (EROFS)", "[2026-12-24 14:00:00 +0000] [1] [INFO] EACCES, going on",
                     'time="2026-12-24T14:00:00Z" level=info msg="chown: operation not permitted"', '{"level":"info","msg":"open /x: read-only file system"}',
                     "\x1b[32minfo\x1b[39m: permission denied on /cache, using memory", "app: debug: permission denied",
                     "INFO  the cache refused: Connection refused, going on without", "[info] No module named uvloop, using asyncio"):
            with self.subTest(line):
                self.assertEqual(of(record("web-1  | " + line + "\nweb-1  | ready\n"))["class"], "health_timeout")
        for line, want in (("Error: EROFS: read-only file system, open '/app/x'", "readonly_fs"), ("Cannot read info: EACCES: permission denied", "permission"),
                           ("Could not write info file: read-only file system", "readonly_fs"), ("ERROR information: permission denied", "permission"),
                           ("INFO connect ECONNREFUSED 10.0.0.5:5432, again in 5 s", "dependency"), ('{"level":"error","msg":"read-only file system"}', "readonly_fs"),
                           ("2026-12-24 14:00:00 INFO start\nweb-1  | EACCES: permission denied, mkdir '/data'", "permission")):
            with self.subTest(line):
                self.assertEqual(of(record("web-1  | " + line + "\n"))["class"], want)

    def test_what_the_check_says_decides_when_nothing_else_can_be_the_reason(self):
        """Its program is missing, or the app refuses the request itself: what the log complains of is not why it is not healthy."""
        other = "web-1  | Error: EACCES: permission denied, mkdir '/cache'\n"
        for want, health in (("health_program", self.NO_PROGRAM), ("health_answer", "web: exit 22, curl: (22) The requested URL returned error: 404"),
                             ("permission", "web: exit 22, curl: (22) The requested URL returned error: 500"), ("permission", "web: exit -1, Health check exceeded timeout (5s)"),
                             ("permission", "web: exit 1")):
            with self.subTest(health):
                got = of(record(other, health=health))
                self.assertEqual((got["class"], got["own"]), (want, "Error: EACCES: permission denied, mkdir '/cache'"))
        got = of(record("Error: Cannot find module 'express'", error="container shop-web-1 exited (1)", health=self.NO_PROGRAM))
        self.assertEqual(got["class"], "missing_part", "it ended by itself")
        nginx = ('web-1  | 2026/12/24 14:00:00 [error] 29#29: *1 open() "/usr/share/nginx/html/%s" failed (%s), client: 127.0.0.1, '
                 'server: localhost, request: "GET /%s HTTP/1.1"\n')
        for path, why, code, want in (("index.html", "13: Permission denied", "403 Forbidden", "permission"),
                                      ("healthz", "2: No such file or directory", "404 Not Found", "health_answer")):
            with self.subTest(code):
                got = of(record(self.NGINX + nginx % (path, why, path), health="web: exit 1, wget: server returned error: HTTP/1.1 " + code))
                self.assertEqual((got["class"], path in got["own"]), (want, True), got)

    def test_a_pull_from_this_servers_own_registry(self):
        said = 'Error response from daemon: Get "http://127.0.0.1:5000/v2/": dial tcp 127.0.0.1:5000: connect: connection refused'
        got = diagnose.classify_failure(said, "shop", "production", stage="pull")
        self.assertEqual((got["class"], got["title"]), ("registry_off", "This server's own image registry did not run"))
        for text, stage, want in ((said.replace("127.0.0.1:5000", "203.0.113.33:443"), "pull", "registry_unreachable"),
                                  ("app: dial tcp 127.0.0.1:5000: connect: connection refused", "health", "dependency")):
            self.assertEqual(diagnose.classify_failure(text, "shop", "production", stage=stage, port=8080)["class"], want)

    def test_the_evidence_is_whole_lines(self):
        """It began with ")" or half a path."""
        d = diagnose._around
        said = ["app-1  | touching what it writes to (a line that is so long that it has to be cut when lines are not looked at)", "x" * 90, "open(x): Permission denied", "y" * 200, "end"]
        text = "\n".join(said)
        at = text.index("Permission")
        self.assertEqual(d(text, at, at + 17), "\n".join(said[:4]))
        self.assertEqual(d("Permission denied", 0, 17), "Permission denied")
        self.assertEqual(d("one\n" + "z" * 5000 + "Permission denied" + "z" * 5000, 5004, 5021), "z" * 160 + "Permission denied" + "z" * 160)
        self.assertEqual(diagnose.classify_failure("a\n" * 200 + "sh: /x: Permission denied\n" + "b\n" * 200)["evidence"].splitlines()[:1], ["a"])

    def test_words_that_say_nothing_change_nothing(self):
        for said in ("", "web: exit 1", None):
            self.assertIn(of(record("listening\n", health=said))["class"], ("health_timeout", "unknown"))


if __name__ == "__main__":
    unittest.main()
