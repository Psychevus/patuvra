#!/usr/bin/python3 -I
"""Compare two host/bench.sh results: host/bench-compare.py pre-virtio-ide post-virtio"""
import json, sys
a, b = (json.load(open(f"/root/platform-evidence/bench-{x}.json")) for x in sys.argv[1:3])
rows = [("disk", "randread_4k_qd32", "iops", True), ("disk", "randread_4k_qd32", "lat_p99_ms", False),
        ("disk", "randwrite_4k_qd32", "iops", True), ("disk", "write_4k_qd1_fsync", "fsync_mean_ms", False),
        ("disk", "write_4k_qd1_fsync", "fsync_p99_ms", False), ("disk", "seqread_1m", "mb_s", True), ("disk", "seqwrite_1m", "mb_s", True)]
print(f"{'metric':38} {a['label']:>16} {b['label']:>16}  change")
for sec, k, f, up in rows:
    x, y = a[sec][k][f], b[sec][k][f]
    print(f"{k + '.' + f:38} {x:>16} {y:>16}  {('+' if y >= x else '') + format((y - x) / x * 100, '.0f')}% {'better' if (y > x) == up else 'worse'}")
for k, v in a["platform"].items():
    w = b["platform"].get(k)
    if isinstance(v, (int, float)) and isinstance(w, (int, float)) and v:
        print(f"{k:38} {v:>16} {w:>16}  {('+' if w >= v else '') + format((w - v) / v * 100, '.0f')}%")
    else:
        print(f"{k:38} {v!s:>16} {w!s:>16}")
print(f"devices: {a['root']} ({a['driver']}) -> {b['root']} ({b['driver']})")
