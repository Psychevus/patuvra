"""Monte Carlo check of the canary's 5xx test (intel.regression_verdict) as canary.judge uses it: re-tested every
30 s on the growing window of each step, the release stopped at the first "regression".

    python3 tools/bench/canary_sim.py [TRIALS] [--seed N]

Each case: both releases' true 5xx rates, total requests per second, the steps (share %, seconds). Under H0 (the same
rate) the printed figure is the false-alarm rate of a whole canary; under H1 it is the chance the regression is caught
before promotion. Results are in docs/canary.md ("How good the test is"); they come from this script, nothing else."""
from __future__ import annotations

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import intel  # noqa: E402

STD = ((10, 300), (50, 300))
CASES = [("H0 1%, 2 rps", .01, .01, 2, STD), ("H0 1%, 10 rps", .01, .01, 10, STD), ("H0 5%, 0.2 rps", .05, .05, .2, STD),
         ("H1 1% -> 5%, 2 rps", .05, .01, 2, STD), ("H1 1% -> 3%, 10 rps", .03, .01, 10, STD),
         ("H1 0.5% -> 2%, 20 rps", .02, .005, 20, STD), ("H1 1% -> 100%, 0.2 rps", 1.0, .01, .2, STD)]


def binom(r, n, p):
    if n <= 0 or p <= 0:
        return 0
    if p >= 1:
        return n
    return r.binomialvariate(n, p)


def canary(r, rate_new, rate_old, rps, steps, min_requests=50) -> bool:
    for share, secs in steps:
        n = k = n0 = k0 = 0
        for _ in range(30, secs + 1, 30):
            tot = int(rps * 30) if rps * 30 >= 1 else int(r.random() < rps * 30)
            dn = binom(r, tot, share / 100)
            n, n0 = n + dn, n0 + tot - dn
            k, k0 = k + binom(r, dn, rate_new), k0 + binom(r, tot - dn, rate_old)
            v = intel.regression_verdict({"requests": n, "errors_5xx": k}, {"requests": n0, "errors_5xx": k0}, min_requests)
            if v["verdict"] == "regression":
                return True
    return False


def main(argv):
    trials = int(argv[0]) if argv and argv[0].isdigit() else 600
    seed = int(argv[argv.index("--seed") + 1]) if "--seed" in argv else 1
    r = random.Random(seed)
    print(f"{trials} canaries per case, seed {seed}")
    for label, rn, ro, rps, steps in CASES:
        hits = sum(canary(r, rn, ro, rps, steps) for _ in range(trials))
        print(f"{label:26s} {hits / trials:7.2%}", flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
