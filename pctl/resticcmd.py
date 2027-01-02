"""How the platform calls restic: with patience for another restic's lock, and with a limit for a target that does not
answer. The questions every module asks of the repository are here too. A leaf: pctl.run and the streams of a
service's dump both ask here."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

LOCK_WAIT = "5m"
NO_WAIT = {"version", "init", "unlock", "help"}
SSH_ARGS = "PAAS_BACKUP_SSH"      # beside restic's own settings: what the ssh to an SFTP target is told (backupstate.backup_env)


EXPORT = "export:"                # a repository of this kind is a directory `pctl export` made: openrepo.py speaks restic's language there


def export_dir(env: dict | None) -> str | None:
    repo = str((env or {}).get("RESTIC_REPOSITORY") or "")
    return repo[len(EXPORT):] if repo.startswith(EXPORT) else None


def argv(cmd: list[str], env: dict | None = None) -> list[str]:
    """A restic command as it is run: it waits for a lock, has the backups' own key for an SFTP target, and an export is read by openrepo.py."""
    if len(cmd) < 2 or cmd[0] != "restic":
        return cmd
    if (repo := str((env or {}).get("RESTIC_REPOSITORY"))).startswith(EXPORT):
        return [sys.executable, "-I", str(Path(__file__).with_name("openrepo.py")), repo[len(EXPORT):], *cmd[1:]]
    wait = cmd[1] not in NO_WAIT and "--no-lock" not in cmd and "--retry-lock" not in cmd
    ssh = (env or {}).get(SSH_ARGS)
    return [cmd[0], *(["--retry-lock", LOCK_WAIT] if wait else []), *(["-o", f"sftp.args={ssh}"] if ssh else []), *cmd[1:]]


def ssh_args(keys) -> str:
    """For an SFTP target: the backups' own key and the other server's host key, both among the platform's keys, so that the
    recovery kit has them. ssh looks into root's home for its own, whatever HOME says, and the units of the timers do not see
    that directory: a backup that worked by hand failed every night. "" where no such key was made."""
    key = os.path.join(keys, "backup_key")
    return "" if not os.path.isfile(key) else (f"-i {key} -o IdentitiesOnly=yes -o UserKnownHostsFile={keys}/backup_known_hosts "
                                               "-o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=20")


ANSWER = 20 * 60          # seconds for a target that does not answer: restic asks again for fifteen minutes, then says why
NO_REPOSITORY = 10        # restic's exit code for "nothing is there yet"
TARGET = "check the target in backup.env and the network, then pctl backup run"
SFTP = ("an SFTP target needs a key, and that server's host key, where the timers can read them: /etc/paas/keys/backup_key and "
        "backup_known_hosts (docs/runbooks/backup-restore.md, \"Set it up\"), then pctl backup run")


def next_step(why: str) -> str:
    return SFTP if re.search(r"host key verification failed|permission denied \(|no .*host key is known|host identification has changed", why, re.I) else TARGET


def repository(p, env: dict) -> tuple[int, str]:
    """The repository is there, or is made now: (0, "") or restic's exit code and why. A code of 1 is a target that is away."""
    code, why = ask_target(p, env)
    if code == NO_REPOSITORY:                     # and for nothing else: a target that is away took the same time again
        code, why = ask_target(p, env, "init")
    return code, why


def ensure_repository(p, env: dict) -> None:
    """The repository is there, or is made now. With one repository a month it appears with the month's first backup,
    whichever command makes it: until 0.25 only the nightly run did, and `service backup`, `service stop` and `service
    reset` failed from midnight to 03:15 on the first of every month."""
    code, why = repository(p, env)
    if code != 0:
        raise p.PctlError(p.redact(why) or "restic init failed", hint=next_step(why))


def ask_target(p, env: dict, *cmd: str, limit: int = ANSWER) -> tuple[int, str]:
    """(restic's exit code, what it said last) for a small question to the backup target: by default, is it there."""
    try:
        r = p.run(["restic", *(cmd or ("cat", "config"))], check=False, env=env, timeout=limit)
    except subprocess.TimeoutExpired:
        return 1, f"the backup target took the connection and did not answer for {round(limit / 60)} minutes"
    return r.returncode, (r.stderr or r.stdout or "")[-300:]


def set_dir(path: str, mode: int, uid: int, gid: int) -> None:
    """Owner and mode of a restored directory, through a descriptor: what it holds came from somewhere else."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def put_tree(p, env: dict, snap: str, src: str, dst: str, *options: str) -> None:
    """What the snapshot has below `src`, into `dst`, and `dst` itself as `src` was. `restic restore SNAP:src` gives every
    file its owner and mode and leaves the directory it restores into as it found it: a volume's root stayed the
    engine's (uid 0 of the containers), and an app that runs as another user could read all of its files and create none,
    not even SQLite's journal (found by poc/lost-server-guest.sh)."""
    p.run(["restic", "restore", f"{snap}:{src}", "--target", dst, *options], env=env, timeout=6 * 3600)
    r = p.run(["restic", "ls", "--json", "--no-lock", snap, src], env=env, timeout=900)
    for line in r.stdout.splitlines():
        n = json.loads(line)
        if n.get("path") == src and n.get("type") == "dir":
            m = int(n.get("mode", 0o755))                    # Go's: the permissions, and its own bits for the rest
            set_dir(dst, (m & 0o777) | (0o4000 if m >> 23 & 1 else 0) | (0o2000 if m >> 22 & 1 else 0) | (0o1000 if m >> 20 & 1 else 0),
                    int(n.get("uid", 0)), int(n.get("gid", 0)))
            return
    raise p.PctlError(f"the snapshot {snap[:8]} does not say whose directory {src} was")
