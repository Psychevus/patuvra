"""Host profile (pctl/hostprofile.py): interpretation of measurements, planner hints, drift; and the
pctl helpers that compare profiles. No I/O except one tiny flush test in a temp directory."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import hostprofile as H  # noqa: E402


def prof(flush=1.5, qd1=14000, par=120000, p50=0.07, vcpus=8, mem=11959, steal=0.1, scaling=7.5, driver="virtio_blk", queues=8):
    return {"facts": {"vcpus": vcpus, "memory_mb": mem, "cpu_model": "X", "disk": {"driver": driver, "queues": queues}},
            "flush": {"p50_ms": flush, "p99_ms": flush * 1.3}, "read_qd1": {"iops": qd1, "p50_ms": p50},
            "read_parallel": {"iops": par, "p50_ms": p50 * 2}, "cpu": {"scaling": scaling, "sha256_mb_s_1": 2500}, "steal_pct": steal}


class Character(unittest.TestCase):
    def test_virtio_flash_flush_bound(self):
        c = H.character(prof())
        self.assertIn("low-latency flash", c["storage"])
        self.assertEqual(c["commit_ceiling_per_writer"], 667)
        self.assertIn("1.5 ms", c["durable_commit"])
        self.assertIn("dedicated cores", c["cpu"])

    def test_emulated_ide_is_recognised(self):
        c = H.character(prof(qd1=7300, par=7400, p50=0.13, driver="sd", queues=1))
        self.assertIn("single-queue", c["storage"])

    def test_plp_cache(self):
        self.assertIn("nearly free", H.character(prof(flush=0.05))["durable_commit"])

    def test_contention(self):
        self.assertIn("contended", H.character(prof(steal=9))["cpu"])
        self.assertIn("scale to only", H.character(prof(scaling=3))["cpu"])

    def test_safe_budget_arithmetic(self):
        m = H.character(prof(mem=12000), platform_rss_mb=300)["memory"]
        self.assertEqual(m["page_cache_floor_mb"], 1200)
        self.assertEqual(m["safe_budget_mb"], (12000 - 300 - 1200 - 512 - 256) // 256 * 256)
        self.assertEqual(H.character(prof(mem=2048))["memory"]["page_cache_floor_mb"], 1024)   # floor on small hosts
        self.assertEqual(H.character(prof(mem=1024))["memory"]["safe_budget_mb"], 0)

    def test_other_workloads_come_out_of_the_budget(self):
        # a 4 GB VM on a 12 GB host: the apps cannot be promised that memory too
        m = H.character(prof(mem=12000), platform_rss_mb=300, other_rss_mb=4200)["memory"]
        self.assertEqual(m["other_workloads_mb"], 4200)
        self.assertEqual(m["safe_budget_mb"], (12000 - 300 - 4200 - 1200 - 512 - 256) // 256 * 256)
        # profiled without the VM, checked while it runs (and the other way round)
        free = H.character(prof(mem=12000), platform_rss_mb=300)["memory"]
        self.assertEqual(H.safe_budget_now_mb(free, 4200), m["safe_budget_mb"])
        self.assertEqual(H.safe_budget_now_mb(m, 0), free["safe_budget_mb"])
        self.assertEqual(H.safe_budget_now_mb({"safe_budget_mb": 9728}, 0), 9728)           # older profiles
        self.assertEqual(H.safe_budget_now_mb({"safe_budget_mb": 512}, 4000), 0)


class Hints(unittest.TestCase):
    def test_fast_queued_storage(self):
        self.assertEqual(H.pg_hints(prof()), {"random_page_cost": "1.1", "effective_io_concurrency": "16",
                                             "maintenance_io_concurrency": "16"})

    def test_slow_single_queue_keeps_defaults(self):
        self.assertEqual(H.pg_hints(prof(qd1=7300, par=7400, p50=0.3)),
                         {"random_page_cost": "4", "effective_io_concurrency": "1", "maintenance_io_concurrency": "2"})

    def test_no_profile_no_hints(self):
        self.assertEqual(H.pg_hints({}), {})

    def test_hints_reach_pg_settings_but_nothing_else(self):
        import services as S
        s = S.pg_settings(512, {"random_page_cost": "1.1", "fsync": "off"})
        self.assertEqual(s["random_page_cost"], "1.1")
        self.assertNotIn("fsync", s)                    # durability can never be changed this way
        self.assertNotIn("random_page_cost", S.pg_settings(512))


class Drift(unittest.TestCase):
    def sample(self, f=1.6, r=0.07, st=0.1):
        return {"flush_p99_ms": f, "read_qd1_p50_ms": r, "steal_pct": st}

    def test_needs_two_consecutive_samples(self):
        p = prof()
        self.assertEqual(H.drift(p, [self.sample(), self.sample(f=40)]), [])
        k = [x["kind"] for x in H.drift(p, [self.sample(f=40), self.sample(f=35)])]
        self.assertEqual(k, ["storage_flush_degraded"])

    def test_steal_and_reads(self):
        k = {x["kind"] for x in H.drift(prof(), [self.sample(r=2, st=12)] * 2)}
        self.assertEqual(k, {"storage_read_degraded", "cpu_steal"})

    def test_quiet_when_healthy(self):
        self.assertEqual(H.drift(prof(), [self.sample()] * 5), [])


class Measure(unittest.TestCase):
    def test_what_is_measured_on_has_no_name(self):
        """R14-215: for the seconds of a measurement there was a file of up to 256 MiB in the state tree, root's alone. The
        check of what Bridge can read named it, a backup copied it, and a measurement that was killed left it there."""
        with tempfile.TemporaryDirectory() as d:
            left = ".paas-read-ab12cd34"                      # by a measurement of 0.26 that was killed
            (Path(d) / left).write_bytes(b"noise")
            seen = []
            real = {n: getattr(H.os, n) for n in ("fdatasync", "fsync")}

            def look(name):
                return lambda fd: (seen.append(sorted(x.name for x in Path(d).iterdir())), real[name](fd))[1]

            def reads(path, size, seconds, threads=1):
                fd = os.open(path, os.O_RDONLY)               # as the readers do: by its descriptor, without a name
                try:
                    seen.append(sorted(x.name for x in Path(d).iterdir()))
                    self.assertEqual((os.fstat(fd).st_size, os.fstat(fd).st_nlink), (size, 0))
                finally:
                    os.close(fd)
                return {"threads": threads, "iops": 1, "p50_ms": 1.0, "p99_ms": 1.0}
            with mock.patch.multiple(H.os, fdatasync=look("fdatasync"), fsync=look("fsync")), mock.patch.object(H, "random_reads", reads):
                got = H.quick(d)
            self.assertGreater(len(seen), 3)
            self.assertEqual([x for x in seen if set(x) - {left}], [], "a name while it was measured on")
            self.assertEqual((seen[0], list(Path(d).iterdir()), got["read_qd1_p50_ms"]), ([left], [], 1.0))

    def test_flush_and_reads_run_in_a_temp_dir(self):
        with tempfile.TemporaryDirectory() as d:
            f = H.flush_latency(d, seconds=0.2, max_ops=20)
            self.assertGreater(f["ops"], 0)
            self.assertEqual(list(Path(d).iterdir()), [])          # nothing left behind


class Disk(unittest.TestCase):
    def test_the_disk_backing_the_directory_never_a_cdrom(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            name = H.backing_disk(d)
            if name:                                   # a real block device: a whole disk, never a partition
                self.assertTrue(os.path.isdir(f"/sys/block/{name}"))
                self.assertFalse(name.startswith("sr"))
        self.assertIsNone(H.backing_disk("/proc"))      # virtual filesystems have no disk


class Changes(unittest.TestCase):
    def test_provider_migration_is_described(self):
        import pctl as P
        old = prof(flush=3.6, qd1=7400, par=7400, driver="sd", queues=1)
        new = prof(flush=1.5, qd1=14000, par=120000)
        ch = P.host_changes(old, new)
        self.assertTrue(any(c.startswith("disk: sd (1 queues) -> virtio_blk (8 queues)") for c in ch))
        self.assertTrue(any(c.startswith("parallel random reads: 7400 -> 120000") for c in ch))
        self.assertTrue(any(c.startswith("durable commit") for c in ch))
        self.assertEqual(P.host_changes(new, prof(flush=1.6)), [])   # noise is not a change


if __name__ == "__main__":
    unittest.main()
