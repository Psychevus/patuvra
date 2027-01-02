#!/usr/bin/env python3
"""The Terraform and OpenTofu provider against an installed server (docs/terraform.md), with the real program: plan, apply, change, destroy, import.

    cd integrations/terraform && go build -trimpath -o /tmp/provider/terraform-provider-patuvra .
    sudo python3 tests/interop/terraform.py --tofu /usr/local/bin/tofu --provider /tmp/provider

On the server itself, as root: it makes a key of a day, and takes the app and the key away at the end. Not a part of the release gate: it needs a program that
the server does not have.

  plans         a plan shows the app that is to come, and changes nothing
  refuses       what the server's validator refuses is an error of the plan
  applies       the apply ends when the app answers at its public name, and the plan after it is empty
  drift         what somebody changed on the server shows in the next plan, and a plan that does not know of it does not write over it
  adds          an environment more is one more release, and the other one's stays
  fails         a release that does not come up is a failed apply with its reason, and the release before it goes on serving
  ends          an environment that leaves with end_removed_environments ends
  destroys      the app is gone from Git and from the server; its volumes are there
  imports       an app that was there before is taken over without a change
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(ROOT / "tests" / "realistic")]
import api_e2e as api  # noqa: E402
import comeup_e2e  # noqa: E402
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

CHECKS, check = 9, ci.check
MAIN = '''terraform {
  required_providers {
    patuvra = { source = "psychevus/patuvra" }
  }
}
provider "patuvra" { address = "http://127.0.0.1:7070" }
variable "end" { default = false }
variable "minutes" { default = 3 }
resource "patuvra_app" "it" {
  name                     = "%s"
  compose                  = file("${path.module}/compose.yaml")
  paas                     = file("${path.module}/paas.toml")
  end_removed_environments = var.end
  wait_minutes             = var.minutes
}
data "patuvra_server" "here" {}
data "patuvra_environments" "its" {
  app        = patuvra_app.it.name
  depends_on = [patuvra_app.it]
}
output "mode" { value = data.patuvra_server.here.mode }
output "health" { value = { for e in data.patuvra_environments.its.environments : e.env => e.health } }
output "releases" { value = patuvra_app.it.releases }
''' % api.APP


class Tofu:
    def __init__(self, tofu: str, provider: str, key: str, at: Path):
        self.tofu, self.at = tofu, at
        (at / "rc").write_text(f'provider_installation {{\n  dev_overrides {{ "psychevus/patuvra" = "{provider}" }}\n  direct {{}}\n}}\n')
        (at / "main.tf").write_text(MAIN)
        self.env = {**os.environ, "TF_CLI_CONFIG_FILE": str(at / "rc"), "PATUVRA_API_KEY": key, "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}

    def files(self, f: dict) -> None:
        for name, text in f.items():
            (self.at / name).write_text(text)

    def __call__(self, *args: str) -> tuple[int, str]:
        r = subprocess.run([self.tofu, *args, *(["-no-color"] if args[0] != "output" else [])], cwd=self.at, env=self.env, capture_output=True, text=True, timeout=600)
        return r.returncode, r.stdout + r.stderr

    def out(self) -> dict:
        rc, said = self("output", "-json")
        return {k: v["value"] for k, v in json.loads(said).items()} if rc == 0 else {}


def life(ctx, t: Tofu, key: str) -> None:
    image = ci.own_copy(f"127.0.0.1:5000/{api.APP}", comeup_e2e.BUSYBOX)
    one, two = api.files(ctx, image, "one", ("production",)), api.files(ctx, image, "two", ("production",))
    before = api.head(ctx)
    t.files(one)
    rc, said = t("plan", "-detailed-exitcode")
    check("plans", rc == 2 and "patuvra_app.it will be created" in said and api.head(ctx) == before and key not in said, rc=rc, said=said[-900:])
    t.files({"paas.toml": one["paas.toml"].replace(ctx.p["domain"], "elsewhere.example")})
    rc, said = t("plan")
    check("refuses", rc == 1 and "refuses the files" in said and "outside the allowed" in " ".join(said.split()) and api.head(ctx) == before, rc=rc, said=said[-900:])

    t.files(one)
    rc, said = t("apply", "-auto-approve")
    says, out = api.served(ctx), t.out()
    again, more = t("plan", "-detailed-exitcode")
    check("applies", rc == 0 and says == "one" and out.get("mode") == "local-commit" and out.get("health") == {"production": "healthy"} and set(out.get("releases", {})) == {"production"} and again == 0,
          rc=rc, said=said[-900:], says=says, out=out, again=(again, more[-900:]))

    now = api.ask(key, "/app", app=api.APP)[1]
    did = api.apply(key, two, now["base"])[1]                                                # somebody else, by another way
    api.wait(key, did, "production")
    t.files(api.files(ctx, image, "three", ("production",)))
    blind, said = t("apply", "-auto-approve", "-refresh=false")
    t.files(one)
    rc, shown = t("plan", "-detailed-exitcode")
    check("drift", blind == 1 and "changed by somebody else" in " ".join(said.split()) and api.served(ctx) == "two" and rc == 2 and '"two"' in shown and "updated in-place" in shown, blind=(blind, said[-600:]), plan=(rc, shown[-900:]))

    both = api.files(ctx, image, "two", ("production", "qa"))
    t.files(both)
    was = pctl.Ctx().active(api.APP, "production")["release"]
    rc, said = t("apply", "-auto-approve")
    out = t.out()
    check("adds", rc == 0 and out.get("health") == {"production": "healthy", "qa": "healthy"} and out["releases"]["production"] == was, rc=rc, said=said[-900:], out=out)

    broken = json.loads(both["compose.yaml"])
    broken["services"]["web"]["command"] = ["sh", "-c", "echo it cannot start; exit 3"]
    t.files({"compose.yaml": json.dumps(broken, indent=1)})
    rc, said = t("apply", "-auto-approve")
    check("fails", rc == 1 and "does not serve it" in " ".join(said.split()) and api.served(ctx) == "two", rc=rc, said=said[-1500:], says=api.served(ctx))

    t.files(two)
    rc, said = t("apply", "-auto-approve", "-var", "end=true")
    check("ends", rc == 0 and not api.running("qa") and len(api.volumes("qa")) == 1 and api.served(ctx) == "two" and t.out().get("health") == {"production": "healthy"}, rc=rc, said=said[-900:], left=api.running("qa"))

    rc, said = t("destroy", "-auto-approve", "-var", "end=true")
    gone = api.ask(key, "/app", app=api.APP)[1]
    check("destroys", rc == 0 and not gone["exists"] and not api.running("production") and len(api.volumes("production")) == 1, rc=rc, said=said[-900:], gone=gone)

    did = api.apply(key, one, "new")[1]
    api.wait(key, did, "production")
    t.files(one)
    rc, said = t("import", "patuvra_app.it", api.APP)
    again, more = t("plan", "-detailed-exitcode", "-var", "minutes=15")                      # what an import takes when nothing is said
    check("imports", rc == 0 and again == 0, rc=rc, said=said[-600:], again=(again, more[-900:]))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tofu", required=True, help="the program: tofu or terraform")
    ap.add_argument("--provider", required=True, help="the directory with the provider that was built")
    a = ap.parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    k = json.loads(subprocess.run(["pctl", "--json", "api-key", "add", "terraform test", "--role", "admin", "--days", "1"], capture_output=True, text=True, timeout=60).stdout)
    try:
        with tempfile.TemporaryDirectory() as d:
            life(ctx, Tofu(a.tofu, a.provider, k["key"], Path(d)), k["key"])
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        ci.ctl("api-key", "revoke", k["id"])
        ci.away(ctx, api.APP)
        for v in api.volumes("production") + api.volumes("qa"):
            subprocess.run(["docker", "volume", "rm", v], capture_output=True, timeout=60)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"the provider: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
