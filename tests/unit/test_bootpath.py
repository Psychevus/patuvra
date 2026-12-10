import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import bootpath as b  # noqa: E402

LINUX = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"


class CoreLocation(unittest.TestCase):
    def table(self, *parts, label="gpt"):
        return {"label": label, "partitions": [{"start": s, "size": n, "type": t} for s, n, t in parts]}

    def test_layouts(self):
        prod = self.table((4096, 10**8, LINUX))                       # this provider's image
        self.assertEqual(b.core_location(prod, True, 2048), "unpartitioned_gpt")
        good = self.table((2048, 2048, b.BIOS_BOOT), (4096, 10**8, LINUX))
        self.assertEqual(b.core_location(good, True, 2048), "bios_boot_partition")
        self.assertEqual(b.core_location(self.table((2048, 10**8, "83"), label="dos"), True, 1), "post_mbr_gap")
        self.assertEqual(b.core_location(prod, True, 5000), "inside_partition")
        self.assertEqual(b.core_location(prod, False, None), "none")

    def test_debconf(self):
        text = "* grub-pc/install_devices:\n* grub-pc/install_devices_empty: true\n  grub-pc/install_devices_disks_changed: /dev/vda\n"
        self.assertEqual(b.debconf_devices(text), {"install_devices": [], "install_devices_empty": True})
        self.assertEqual(b.debconf_devices("* grub-pc/install_devices: /dev/sda, /dev/sdb\n")["install_devices"], ["/dev/sda", "/dev/sdb"])


class Findings(unittest.TestCase):
    base = {"readable": True, "firmware": "bios", "mbr_grub": True, "table": "gpt", "bios_boot_partition": False,
            "core_location": "unpartitioned_gpt", "core_lba": 2048, "install_devices": [], "boot_modules_match_package": False,
            "boot_modules_date": "2024-04-26", "grub_pc_package": "2.12-1ubuntu7.3"}

    def test_this_provider_image_is_one_low_finding(self):
        f = b.findings(self.base)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "low")
        self.assertIn("never written to the disk", f[0]["detail"])
        self.assertIn("sector 2048", f[0]["detail"])

    def test_vanished_install_device_is_medium(self):
        f = b.findings({**self.base, "install_devices": ["/dev/sda-that-does-not-exist"]})
        self.assertEqual(f[0]["severity"], "medium")

    def test_healthy_layouts_are_silent(self):
        self.assertEqual(b.findings({**self.base, "bios_boot_partition": True, "core_location": "bios_boot_partition",
                                     "install_devices": ["/"], "boot_modules_match_package": True}), [])
        self.assertEqual(b.findings({**self.base, "firmware": "uefi"}), [])
        self.assertEqual(b.findings({"readable": False}), [])


if __name__ == "__main__":
    unittest.main()
