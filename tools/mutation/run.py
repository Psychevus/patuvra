#!/usr/bin/env python3
"""Are the tests of the most important paths able to fail? Each deliberate error of mutants.py goes into a copy of the
tree on its own, and the unit tests of its area run against it.

    tools/mutation/run.py [--area A,B] [--id X,Y] [--jobs N] [--out FILE.json] [--list]
    tools/mutation/run.py --check                  every mutant still fits the code and still compiles (a unit test)

`noticed`: a test failed, or the run did not end. `missed`: every test passed; exit 1 when one was. An area's tests are
run once on the unchanged copy first: a module that fails there (this machine lacks something) is left out and named.
Not part of the fast suite: before a release and after a change of these paths."""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(1, str(ROOT / "pctl"))
import safefs  # noqa: E402
from mutants import M  # noqa: E402

CORE = ("test_engine test_decide test_lifecycle test_holds test_failures test_desired test_envstate test_deploy_recovery test_canary_replaced test_boot_recovery "
        "test_edge_reliability test_datastate test_previews test_job_retire test_evidence_kept test_release_step test_silent_failures "
        "test_safefs test_gittrust test_canary test_replicas test_pctl test_image_gc test_migration_admission").split()
OF_CORE = ("deploy recover teardown gc prune_releases rollback reconcile watchdog routes safefs holds failures").split()   # the areas CORE is for
TESTS = {
    "turns": ["test_turns"],
    "machine": ["test_machine"], "at-rest": ["test_cli_help", "test_entry_points"],
    "desired": ["test_desired"],
    "datastate": "test_datastate test_epochs test_migration_admission test_canary test_admission_model test_canary_model "
                 "test_canary_replaced test_previews test_release_step test_pitr test_lifecycle test_holds".split(),
    "ledger": "test_jobs test_ledger_witness test_release_step test_job_retire test_lost_notes test_migration_admission "
              "test_record_growth test_rootcall test_evidence_kept test_silent_failures test_pctl".split(),
    "job-state": "test_jobstate test_jobs test_standby test_host_restore test_pctl".split(),
    "scale": "test_scaling test_replicas".split(), "api": ["test_apiv1"], "objectives": ["test_objectives"], "logsearch": "test_logsearch test_laptop".split(), "laptop": "test_laptop test_onboarding".split(), "orgs": "test_orgs test_team test_laptop".split(), "usage": ["test_usage"], "auditsign": ["test_auditsign"], "ports": "test_ports test_diagnose test_pctl".split(), "egress": "test_egress test_pctl test_own_containers test_regfence".split(), "telemetry": "test_telemetry test_redaction test_edge_handover".split(),
    "canary": "test_canarystate test_canary_record test_canary test_canary_replaced test_canary_model test_admission_model test_migration_admission test_replicas "
              "test_release_step test_silent_failures test_lifecycle".split(),
    "fencing": "test_fencing test_fencing_model test_fencing_confirmed test_standby test_boot_recovery".split(),
    "handover": "test_handover test_standby test_fencing".split(), "network": "test_netintel test_notify".split(),
    "takeover-proof": "test_takeover_proof test_standby test_fencing_confirmed".split(),
    "pair": "test_standby_care test_standby_liveness test_takeover test_standby test_fencing test_doctor_apart test_services".split(),
    "pitr": "test_pitr test_binding_owner test_backup_manifest test_migration_admission test_standby test_silent_failures "
            "test_services".split(),
    "builds": "test_build_waits test_builder".split(),
    "fetching": "test_fetching test_turns test_desired test_autodeploy test_rehearse".split(),
    "imagegc": "test_image_gc test_registry_name test_attention".split(),
    "epochs": "test_epochs test_admission_model".split(),
    "rehearse": ["test_rehearse"],
    "buildcache": ["test_build_cache"],
    "ingress": ["test_ingress"], "guard": ["test_dockerguard"], "attention": ["test_attention"],
    "broker_access": ["test_broker_access", "test_hostprofile"],
    "proof": "test_schema_proof test_service_restore test_supabase test_services".split(),
    "making": "test_making test_service_create test_seeding test_binding_owner test_service_restore test_host_restore".split(),
    "revive": ["test_service_revive"],
    "parts": ["test_plane_parts"],
    "unreadable": "test_unreadable_app test_holds test_damaged_records test_rehearse test_migration_admission".split(),
    "docker-silent": ["test_dockerask"],
    "git-silent": ["test_desired", "test_autodeploy"],
    "docker-down": ["test_dockerdown"],
    "patterns": ["test_patterns"], "ufw": ["test_ufwrules"],
    "out-of-reach": ["test_cutoff", "test_service_revive", "test_dockerdown", "test_netroom"],
    "whose-container": ["test_own_containers", "test_uninstall"],
    "clock": ["test_clock", "test_holds"],
    "readings": ["test_pctl"],
    "cut-off": ["test_srccache", "test_desired", "test_boot_recovery", "test_autodeploy", "test_pitr"],
    "cut-off-upgrade": [f"test_upgrade.Upgrade.test_{t}" for t in (                  # the whole module takes minutes
        "a_checkout_that_was_cut_off_is_written_again", "a_checkout_that_was_cut_off_is_written_again_by_a_second_try_too",
        "a_checkout_that_fails_goes_back_and_says_so", "the_lock_file_of_a_git_that_is_gone_and_of_one_at_work",
        "a_file_of_somebody_elses_where_the_release_has_one", "an_index_that_cannot_be_read_hides_no_change")],
    "slow-requests": ["test_arrivals"],
    "services-apart": ["test_svcfence", "test_restarts", "test_services", "test_supabase", "test_routewatch", "test_fwrules", "test_boot_recovery", "test_regfence", "test_fleet",
                       "test_own_containers"],
    "fleet": ["test_fleet", "test_lifecycle", "test_edge_reliability"],
    "composecache": ["test_composecache", "test_safefs"],
    "networks": ["test_netroom", "test_failures"],
    "engineapi": ["test_engineapi"],
    "lost-server": "test_host_restore test_service_restore test_former_data test_boot_recovery test_restarts test_fetching test_autodeploy test_edgekeep test_takeover test_install".split(),
    "edge-kept": ["test_edgekeep"], "registry-kept": ["test_registrykeep", "test_standalone", "test_image_gc"], "maintenance": ["test_maintenance_window"],
    "uploads": ["test_uploads", "test_intake", "test_entry_points"],
    "stepup": ["test_stepup", "test_session_credentials"],
    "outbox": ["test_outbox", "test_intake", "test_regfence"],
    "accounts": ["test_team", "test_broker_access"],
    "sso": ["test_team"],
    "gitrepo": ["test_gitrepo"],
    "bringback": ["test_engine", "test_hostdirs"],
    "service-ends": ["test_service_ends", "test_service_restore", "test_service_create", "test_svcrecord", "test_operator_lines"],
    "restore-cut": ["test_former_data", "test_terminal"],
    "doors": ["test_doors"], "domain": ["test_domains", "test_mcp_remote"], "access": ["test_wgaccess"],
    "answers": ["test_holds", "test_diagnose", "test_envstate"],
    "ask": ["test_ask"], "up-metrics": ["test_openmetrics"], "no-links": ["test_root_chmods", "test_intake", "test_supabase", "test_openmetrics"],
    "odd-requests": ["test_mcp_remote", "test_calls_fit", "test_weblogin"],
    "kept-out": ["test_weblogin", "test_team", "test_stepup", "test_mcp_remote"],
    "log-share": ["test_logrelay", "test_loglost"],
    "takeover-figures": ["test_dr"],
    "soak": ["test_soak"],
    "upgrade-ways": ["test_upgrades", "test_release_evidence_strict.TheWaysTheReleaseNames"],
    "left-behind": "test_safefs test_objectstore test_supabase test_service_revive test_mariadb test_evidence_kept test_engine test_netintel".split(),
    "upgrade-list": ["test_upgrade_list"], "way-back": "test_way_back test_orgs test_egress test_wgaccess".split(),
    "register-state": ["test_register"], "two-writers": ["test_svcrecord"],
    "provider-lock": ["test_backup_lock_tool", "test_s3lock"],
    "second-address": ["test_second_address", "test_unsent"], "way-out": ["test_unsent", "test_alive", "test_notify"],
    "names": ["test_hostclaims", "test_migrate", "test_supabase", "test_cli_exit"],
    "name-moves": ["test_name_moves", "test_engine", "test_decide", "test_canary"],
    "door": ["test_name_moves", "test_engine", "test_canary", "test_serving", "test_previews"], "compared": ["test_pctl", "test_engine"],
    "own-answers": ["test_doctor_apart", "test_installed_release"],
    "truth": ["test_console_broker", "test_datasafety", "test_recovery_points", "test_netintel", "test_plainwords", "test_operator_lines", "test_standalone", "test_integrations", "test_calls_fit",
              "test_situation", "test_backup_facts", "test_pctl"],
    "out-of-memory": ["test_outofmemory", "test_supabase", "test_doctor_apart", "test_pctl"],
    "redaction": ["test_redaction", "test_envstate"],
    "unexpected": ["test_unexpected", "test_guide", "test_team", "test_aside", "test_standby", "test_backup_facts", "test_export"],
    "compose": ["test_newvolumes", "test_composeimport", "test_composevalues", "test_edge_probe", "test_dockerguard", "test_seeding", "test_engine", "test_rehearse", "test_render_golden"],
    "composevalues": "test_composevalues test_composeimport test_pctl test_svcfence test_cutoff test_envclone test_appsettings test_secretedit "
                     "test_broker_origin test_rehearse test_parts_that_end test_ownimage".split(),
    "comeup": "test_comeup test_engine test_restarts test_rehearse test_edge_probe test_boot_recovery".split(),
    "disk-unwritable": ["test_operator_lines", "test_notify", "test_doctor_apart"],
    "serving": "test_serving test_svcrecord test_backuprun test_release_integrity test_engine".split(),
    "deletion-lock": ["test_s3lock", "test_backup_target", "test_integrations"],
    "backuprun": "test_backuprun test_backup_levels test_services test_backup_manifest".split(),
    "whose-backup": "test_backup_facts test_recovery_points test_backup_manifest test_host_restore".split(),
    "other-compose": "test_composevalues test_install test_srccache".split(),
    "export": "test_export test_standstill test_deepwalk test_openrepo test_live_files test_sqlitecopy test_supabase".split(),
    "remote-builds": "test_remote_builds test_builder".split(),
    "servers": ["test_servers"],
    "aoflog": ["test_aoflog"],
    "keyexchange": ["test_quicprobe", "test_keyexchange", "test_tlsprobe", "test_cryptoposture", "test_backup_target"],
    "objectstore": ["test_objectstore", "test_s3sign", "test_standby", "test_host_restore", "test_openrepo", "test_rehearse", "test_backuprun"],
    "mariadb": ["test_mariadb", "test_binlog", "test_bindparts", "test_redaction", "test_migration_admission", "test_pitr", "test_dockerguard", "test_rehearse"],
    "live-files": "test_sqlitecopy test_live_files test_backuprun test_backup_manifest test_host_restore".split(),
    "files-back": "test_files_back test_clock test_backup_facts test_host_restore test_recovery_points test_vault test_backup_manifest".split(),
    "others-place": ["test_desired", "test_standby", "test_host_restore"],
    "to-app": ["test_replicas", "test_canary", "test_previews", "test_edge_reliability", "test_routewatch", "test_edge_handover"],
    "started-again": ["test_restarts", "test_replicas", "test_plane_parts", "test_service_revive", "test_supabase"],
    "firewall": ["test_fwrules", "test_reach", "test_wgaccess"], "forwarding": ["test_forwarding"], "no-rsync": ["test_standby_liveness"],
    "goes-on": ["test_release_step", *(f"test_jobs.{c}" for c in ("Run", "Identity", "ModelFound", "ReleaseStep", "StepCutOff")), "test_ledger_witness"],
    "overload": ["test_overload", "test_edgekeep", "test_registrykeep", "test_canary", "test_dockerdown", "test_boot_recovery"],
    "app-rights": ["test_pgrights", "test_upgrade_list", "test_db_jobs", "test_mariadb", "test_binlog", "test_previews", "test_binding_owner"],
    "loglost": ["test_loglost"], "leftout": ["test_leftout"],
    "startcmd": ["test_startcmd"], "nodeapp": ["test_nodeapp"], "repokind": ["test_repokind", "test_recipes", "test_appkind"], "pywheels": ["test_pywheels"],
    "buildwhy": ["test_buildwhy"], "dbmigrate": ["test_dbmigrate"], "wizard": ["test_services", "test_binding_owner", "test_autodeploy", "test_builder", "test_leftout", "test_former_data", "test_service_restore"],
    "unit-time": ["test_unittime", "test_release_step.Deploy", "test_boot_recovery"],
    "updates-restart": ["test_owner_settings", "test_uninstall"], "this-docker": ["test_entry_points", "test_engineapi", "test_install.WhoeverCalls"],
    "waits-for-jobs": ["test_upgrade.Upgrade.test_a_job_that_runs_is_waited_for_where_the_release_before_would_end_it"],
    "forwarding-said": ["test_diagnose", "test_install.TestInstall.test_a_server_that_lets_no_container_start"],
    "ssh-forwards": ["test_install.TestInstall.test_ssh_that_hands_no_port_on"],
    "proven": ["test_edge_probe", "test_reach", "test_fwrules", "test_failures", "test_engine", "test_diagnose", "test_onboarding"],
    "put-back": ["test_schema_proof", "test_service_restore", "test_datastate"], "plane-memory": ["test_supabase"],
    "own-tmp": ["test_own_tmp", "test_replicas"], "ends": ["test_parts_that_end"],
    "disk-away": "test_lostdata test_engine test_boot_recovery test_doctor_apart test_service_restore test_service_create test_autodeploy test_host_restore test_dockerdown "
                 "test_envstate test_edgekeep test_standby_care test_unreadable_app".split(),
    "gone-back": "test_files_back test_images_back test_making test_backuprun test_boot_recovery test_engine test_recovery_points test_pctl".split(),
    "own-docker": ["test_dockerconf", "test_owner_settings", "test_install", "test_uninstall"],
    "os-updates": ["test_osupdates", "test_maintenance_window", "test_owner_settings", "test_uninstall"], "owner-settings": ["test_owner_settings"], "firewall-on": ["test_ufwrules", "test_install", "test_standalone"], "proxy-kept": ["test_upgrade.ProxyIsLeftAlone.test_it_is_waited_for"],
    "apt-taken": ["test_install.AptIsTaken", "test_release_rollback.GetSh"], "languages": ["test_install.WhoeverCalls", "test_entry_points"],
    "image-signatures": ["test_image_signatures"],
    "image-scan": ["test_image_scan"],
    "canary-steps": ["test_canary", "test_canarystate"],
    "release-proof": ["test_release_evidence_strict", "test_publish.Assets", "test_publish.Notes", "test_publish.Keys", "test_publish.Rulesets", "test_release_signing.Release", "test_release_signing.Sbom"],
    "docker-settings": ["test_dockerconf", "test_uninstall", "test_failures",
                        "test_upgrade.Upgrade.test_what_the_owner_has_in_dockers_settings_stays_on_the_way_there_and_back"],
}


def span(src: str, fn: str) -> tuple[int, int] | None:
    """Where the function, or the class, stands in the source."""
    m = re.search(rf"^( *)(?:(?:async )?def|class) {re.escape(fn)}\b", src, re.M)
    if not m:
        return None
    n = re.compile(rf"^ {{0,{len(m[1])}}}(?:def |class |@|[A-Za-z_#])", re.M).search(src, m.end())
    return m.start(), n.start() if n else len(src)


def apply(mu: dict, src: str) -> tuple[str | None, str | None]:
    """The source with the error in it, or why it does not fit any more."""
    at = span(src, mu["func"]) if mu["func"] else (0, len(src))
    if at is None:
        return None, f"no function {mu['func']}"
    body = src[at[0]:at[1]]
    n = body.count(mu["old"])
    if n != 1:
        return None, f"its text stands {n} times in {mu['func'] or mu['file']}"
    return src[:at[0]] + body.replace(mu["old"], mu["new"]) + src[at[1]:], None


def check(root: Path = ROOT) -> list[str]:
    """What is wrong with the list itself."""
    bad, seen = [], set()
    for mu in M:
        if mu["id"] in seen:
            bad.append(f"{mu['id']}: twice in the list")
        seen.add(mu["id"])
        if mu["area"] not in TESTS and mu["area"] not in OF_CORE:      # its own tests would never be asked: "missed"
            bad.append(f"{mu['id']}: which tests its area {mu['area']!r} has is not in tools/mutation/run.py")
        f = root / mu["file"]
        new, why = apply(mu, f.read_text()) if f.is_file() else (None, f"no file {mu['file']}")
        if new is not None and mu["file"].endswith(".sh"):
            r = subprocess.run(["bash", "-n"], input=new, text=True, capture_output=True, timeout=20)
            why = f"does not parse: {r.stderr.strip()[:160]}" if r.returncode else None
        elif new is not None and mu["file"].endswith(".py"):
            try:
                was = f.read_text()
                at = span(was, mu["func"]) if mu["func"] else None          # the function alone: a file takes 0.1 s
                compile(textwrap.dedent(new[at[0]:at[1] + len(new) - len(was)]) if at else new, mu["file"], "exec")
            except SyntaxError as e:
                why = f"does not compile: {e}"
        if why:
            bad.append(f"{mu['id']} ({mu['what']}): {why}")
    return bad


def copy(to: Path) -> Path:
    shutil.copytree(ROOT, to, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", ".git"))
    return to


def gone(d: Path) -> None:
    """Not by shutil: until Python 3.13 it ends the whole run at a thousand directories in each other, and one of the tests makes them."""
    subprocess.run(["rm", "-rf", "--", str(d)], stderr=subprocess.DEVNULL)


def opened(d: Path, mode: int) -> Path:
    """Root's tests start some programs as another account (a real PostgreSQL, a parser as nobody), which has to get in here. Anybody else's do not: the
    directory stays closed, as mkdtemp made it."""
    if os.geteuid() == 0:
        safefs.ensure_dir(d, mode)
    return d


def tests(tree: Path, module: str, timeout: float = 1200, first: bool = True) -> dict:
    tmp = opened(Path(tempfile.mkdtemp(prefix="t.", dir=tree.parent)), 0o1777)
    env = {**os.environ, "TMPDIR": str(tmp), "GIT_CONFIG_GLOBAL": "/dev/null", "PYTHONPATH": "tests/unit",
           "PYTHONDONTWRITEBYTECODE": "1"}
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, "-m", "unittest", *(["-f"] if first else []), module], cwd=tree, env=env,
                           capture_output=True, text=True, timeout=timeout, errors="replace")
        bad = re.findall(r"^(?:FAIL|ERROR): (\S+ \([^)]*\))", r.stdout + r.stderr, re.M)
        if r.returncode and not bad:
            bad = ["the run itself: " + (r.stderr.strip().splitlines() or ["?"])[-1][:160]]
    except subprocess.TimeoutExpired:
        bad = [f"{module} did not end"]
    finally:
        gone(tmp)
    return {"bad": bad, "seconds": round(time.time() - t0, 1)}


def modules(area: str, only: str | None = None) -> list[str]:
    if only:
        return only.split(",")
    return [m for m in TESTS.get(area, CORE) if (ROOT / "tests" / "unit" / f"{m.split('.')[0]}.py").is_file()]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--area")
    ap.add_argument("--id")
    ap.add_argument("--tests", help="only these test modules, whatever the area (one,two)")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2)))
    ap.add_argument("--out", type=Path)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.check:
        bad = check()
        print("\n".join(bad) or f"{len(M)} mutants fit the code")
        return 1 if bad else 0
    pick = [mu for mu in M if (not a.area or mu["area"] in a.area.split(",")) and (not a.id or mu["id"] in a.id.split(","))]
    if a.list:
        for mu in pick:
            print(f"{mu['id']:5} {mu['area']:12} {mu['func'] or mu['file']}: {mu['what']}")
        return 0
    work = opened(Path(tempfile.mkdtemp(prefix="mutation.")), 0o755)
    out: dict = {"mutants": {}, "left_out": {}}
    trees: list[Path] = []
    lock = threading.Lock()

    def tree() -> Path:
        with lock:
            if trees:
                return trees.pop()
        return copy(opened(Path(tempfile.mkdtemp(prefix="w.", dir=work)), 0o755) / "tree")

    took: dict[str, float] = {}

    def baseline(m: str) -> tuple[str, list[str]]:
        t = tree()
        try:
            r = tests(t, m, first=False)
            took[m] = r["seconds"]
            return m, r["bad"]
        finally:
            trees.append(t)

    def one(mu: dict) -> dict:
        t = tree()
        f = t / mu["file"]
        was = f.read_text()
        new, why = apply(mu, was)
        try:
            if new is None:
                return {**mu, "missed": True, "why": why, "seconds": 0}
            f.write_text(new)
            bad, secs = [], 0.0           # the quick modules first; one that hangs is stopped at four times its usual time
            for m in sorted((m for m in modules(mu["area"], a.tests) if m not in out["left_out"]), key=lambda m: took[m]):
                r = tests(t, m, timeout=60 + 4 * took[m])
                bad, secs = r["bad"], secs + r["seconds"]
                if bad:
                    break
            return {**mu, "missed": not bad, "why": (bad or [None])[0], "seconds": round(secs, 1)}
        finally:
            f.write_text(was)
            trees.append(t)
    try:
        with cf.ThreadPoolExecutor(a.jobs) as ex:
            for m, bad in ex.map(baseline, sorted({m for mu in pick for m in modules(mu["area"], a.tests)})):
                if bad:
                    out["left_out"][m] = bad[:3]
                    print(f"left out here: {m}: {bad[0]}", flush=True)
            print("slowest modules: " + ", ".join(f"{m} {s:.0f}s" for m, s in sorted(took.items(), key=lambda x: -x[1])[:6]), flush=True)
            for r in ex.map(one, pick):
                out["mutants"][r["id"]] = {k: r[k] for k in ("area", "file", "func", "what", "missed", "why", "seconds")}
                print(f"{r['id']:5} {r['area']:12} " + (f"MISSED: {r['what']}" + (f" ({r['why']})" if r["why"] else "") if r["missed"]
                                                       else f"noticed by {r['why']}")[:170], flush=True)
    finally:
        gone(work)
    areas: dict[str, list[int]] = {}
    for v in out["mutants"].values():
        n = areas.setdefault(v["area"], [0, 0])
        n[0] += not v["missed"]
        n[1] += 1
    out["areas"] = {k: {"noticed": n, "of": of} for k, (n, of) in sorted(areas.items())}
    for k, v in out["areas"].items():
        print(f"  {k:12} {v['noticed']:3} of {v['of']:3}  {v['noticed'] / v['of']:.0%}")
    got, all_ = sum(v["noticed"] for v in out["areas"].values()), len(out["mutants"])
    print(f"noticed {got} of {all_}")
    if a.out:
        a.out.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    return 0 if got == all_ else 1


if __name__ == "__main__":
    sys.exit(main())
