"""The platform's own public names: the domain, private access and its certificate, the sign-in on the web, and the vault's channel."""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import safefs

ACCESS_TAG = "managed by paas: private access"      # = domains.PRIVATE


ACME_TAG = "managed by paas: acme"


def _cf_for_host(pctl, ctx, host: str):
    """The Cloudflare integration, refusing any zone that is not the bridge host's own (authorised scope)."""
    import domains, integrations as ig
    cfg = ig.load_secret(ctx, "cloudflare")
    if not cfg or not cfg.get("zone_id"):
        raise pctl.PctlError("connect Cloudflare with a zone ID first (Bridge > Integrations, or pctl integrations connect cloudflare)")
    ig.register_secrets(pctl, cfg, "cloudflare")
    cf = domains.Cloudflare(cfg)
    z = cf.call("GET", f"/zones/{cfg['zone_id']}")
    if not (host == z["name"] or host.endswith("." + z["name"])):
        raise pctl.PctlError(f"{host} is not in the connected zone {z['name']}: refusing")
    return cf, z


def access_dns(pctl, ctx, st: dict) -> dict:
    """bridge host -> private address, DNS-only (never proxied, never AAAA). A record the platform did not
    create is never overwritten."""
    host, ip = st["bridge_host"], st["host_ip"]
    cf, z = _cf_for_host(pctl, ctx, host)
    recs = cf.call("GET", f"/zones/{z['id']}/dns_records?name={host}&per_page=50") or []
    foreign = [r for r in recs if ACCESS_TAG not in (r.get("comment") or "")]
    if any("managed by paas instance" in (r.get("comment") or "") for r in foreign):
        raise pctl.PctlError(f"{host} is Bridge's address through the tunnel (pctl domain): give private access a name of its own "
                             "(pctl access enable --host NAME)")
    if foreign:
        raise pctl.PctlError(f"{host} already has records the platform did not create ({', '.join(r['type'] for r in foreign)}): "
                        "remove them in Cloudflare first")
    body = {"type": "A", "name": host, "content": ip, "proxied": False, "ttl": 300, "comment": ACCESS_TAG}
    mine = next((r for r in recs if r["type"] == "A"), None)
    if mine and mine["content"] == ip and not mine.get("proxied"):
        return {"record": f"{host} A {ip}", "action": "kept"}
    cf.call("PUT", f"/zones/{z['id']}/dns_records/{mine['id']}", body) if mine else cf.call("POST", f"/zones/{z['id']}/dns_records", body)
    ctx.event("access.dns", host=host, ip=ip)
    return {"record": f"{host} A {ip} (DNS only)", "action": "updated" if mine else "created"}


def access_acme(pctl, ctx, st: dict, phase: str) -> dict:
    """certbot --manual hooks (DNS-01): the TXT record goes through the same scoped Cloudflare token, only for
    the bridge host. certbot passes CERTBOT_DOMAIN and CERTBOT_VALIDATION."""
    dom, val = os.environ.get("CERTBOT_DOMAIN", "").lower(), os.environ.get("CERTBOT_VALIDATION", "")
    if dom != st.get("bridge_host") or not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", val):
        raise pctl.PctlError("acme hook: only the bridge host, with a well-formed validation value")
    cf, z = _cf_for_host(pctl, ctx, dom)
    name = f"_acme-challenge.{dom}"
    if phase == "cleanup":
        n = 0
        for r in cf.call("GET", f"/zones/{z['id']}/dns_records?type=TXT&name={name}&per_page=50") or []:
            if ACME_TAG in (r.get("comment") or ""):
                cf.call("DELETE", f"/zones/{z['id']}/dns_records/{r['id']}"); n += 1
        return {"removed": n}
    cf.call("POST", f"/zones/{z['id']}/dns_records", {"type": "TXT", "name": name, "content": val, "ttl": 60, "comment": ACME_TAG})
    for _ in range(40):                                  # until every authoritative server answers it
        if all(val in pctl.run(["dig", "+short", "TXT", name, f"@{ns}"], check=False).stdout for ns in z.get("name_servers") or []):
            break
        time.sleep(3)
    return {"published": name}


def access_tls_deploy(pctl, ctx) -> dict:
    """certbot deploy hook (also usable by hand with RENEWED_LINEAGE=<dir with fullchain.pem, privkey.pem>):
    install the bridge certificate for the front (systemd credentials) and restart the front."""
    import wgaccess as wa
    src = Path(os.environ.get("RENEWED_LINEAGE", ""))
    if not (src / "fullchain.pem").exists() or not (src / "privkey.pem").exists():
        raise pctl.PctlError("RENEWED_LINEAGE must point at a directory with fullchain.pem and privkey.pem")
    pctl.write_atomic(wa.TLS_DIR / "bridge.crt", safefs.read_text(src / "fullchain.pem"), 0o600)
    pctl.write_atomic(wa.TLS_DIR / "bridge.key", safefs.read_text(src / "privkey.pem"), 0o600)
    wa._write(wa.TLS_DROPIN, wa.tls_dropin(), 0o644)
    pctl.run(["systemctl", "daemon-reload"])
    pctl.run(["systemctl", "stop", "paas-console.service"], check=False)     # the next connection loads the new certificate
    pctl.run(["systemctl", "restart", "paas-console-wg.socket"], check=False)
    ctx.event("access.tls", host=wa.load().get("bridge_host"))
    return {"installed": str(wa.TLS_DIR / "bridge.crt")}


def access_tls(pctl, ctx, st: dict) -> dict:
    """A Let's Encrypt certificate for the bridge host by DNS-01: nothing listens publicly for it. The ACME
    account is registered without an e-mail address (nothing personal leaves the host)."""
    if not Path("/usr/bin/certbot").exists():
        pctl.run(["apt-get", "install", "-y", "-qq", "--no-install-recommends", "certbot"])
    gi = Path("/etc/.gitignore")
    if Path("/etc/.git").is_dir() and "/letsencrypt/" not in (safefs.read_text(gi) if gi.exists() else ""):
        with gi.open("a") as f:                              # ACME account and certificate keys stay out of etckeeper
            f.write("/letsencrypt/\n")
    me = "/usr/local/sbin/pctl"
    pctl.run(["certbot", "certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
         "--manual", "--preferred-challenges", "dns", "--key-type", "ecdsa", "--cert-name", "paas-bridge",
         "--manual-auth-hook", f"{me} access acme-auth", "--manual-cleanup-hook", f"{me} access acme-cleanup",
         "--deploy-hook", f"{me} access acme-deploy", "-d", st["bridge_host"], "--keep-until-expiring"])
    if not (Path("/etc/paas/keys/tls/bridge.crt")).exists():    # first issue when the lineage already existed
        os.environ["RENEWED_LINEAGE"] = "/etc/letsencrypt/live/paas-bridge"
        access_tls_deploy(pctl, ctx)
    return {"certificate": st["bridge_host"], "renewal": "certbot.timer (twice daily; deploy hook restarts the front)"}


def read_secret_input(prompt: str) -> str:
    """A secret typed by the owner: hidden on a terminal, else one line from stdin. Never argv
    (auditd records it), never echoed, never logged."""
    if sys.stdin.isatty():
        import getpass
        return getpass.getpass(prompt).strip()
    return sys.stdin.readline(4096).strip()


def vault_action(pctl, ctx, args, who: str) -> dict:
    import vault, integrations as ig
    a, me = args.action, pctl
    try:
        if a == "status":
            return vault.status(ctx)
        if a == "connect":
            tok = read_secret_input("Bot token from @BotFather (Enter keeps the stored one; input hidden): ")
            stored = ig.load_secret(ctx, "telegram")
            if tok:
                res = ig.connect(me, ctx, "telegram", {"bot_token": tok, "chat_id": args.chat or ""}, who)
                del tok
            elif stored and args.chat:                              # confirming one of several channels
                res = ig.connect(me, ctx, "telegram", {"bot_token": stored["bot_token"], "chat_id": args.chat}, who)
            elif stored:
                res = ig.check(me, ctx, "telegram")                 # e.g. the bot was added to the channel since
            else:
                raise pctl.PctlError("no token given")
            sig = vault.signer(create=True)
            out = {k: res.get(k) for k in ("saved", "status", "identity", "error", "caps", "actions", "notes", "choices")}
            out["signer"] = sig["fingerprint"]
            conf, tg = vault.configured(ctx, ig)
            if res.get("status") == "connected" and tg and tg.get("chat_id") and conf["recipients"]:
                # the first copy starts now, as the timer would run it (locked, logged, notifications on failure)
                r = subprocess.run(["systemctl", "start", "--no-block", "paas-vault.service"], capture_output=True, timeout=30)
                out["first_copy"] = "started in the background: pctl vault status" if r.returncode == 0 else \
                    "run it now: pctl vault push"
            return out
        if a == "recipient":
            sub = (args.arg or ["list"])[0]
            if sub == "list":
                return {"recipients": vault.status(ctx)["recipients"]}
            if sub == "add" and (len(args.arg) >= 2 or args.file):
                # a 1959-character post-quantum key is easiest to pass as a file or on stdin ("-")
                if args.file:
                    key = vault.read_recipient_file(args.file)
                elif args.arg[1:] == ["-"]:
                    key = sys.stdin.read(65536).strip()
                else:
                    key = " ".join(args.arg[1:])
                res = vault.recipient_add(key, args.label or "", pctl.iso())
                res["signer"] = vault.signer(create=True)["fingerprint"]
                ctx.event("vault.recipient_added", label=res["recipient"], fingerprint=res["fingerprint"], by=who)
                return res
            if sub == "remove" and len(args.arg) == 2:
                res = vault.recipient_remove(args.arg[1])
                ctx.event("vault.recipient_removed", which=args.arg[1], by=who)
                return res
            raise pctl.PctlError("pctl vault recipient add KEY|-|--file F [--label NAME] | remove LABEL | list")
        if a == "push":
            with pctl.locked(ctx, "vault"):
                return vault.push(me, ctx, if_configured=args.if_configured)
        if a == "check":
            return vault.check(me, ctx, full=args.all)
        if a == "proof":
            line = " ".join(args.arg) or read_secret_input("Proof line (PVPROOF1 ...): ")
            return vault.record_proof(me, ctx, line, who)
        if a == "challenge":
            if args.arg[:1] == ["verify"]:
                code = " ".join(args.arg[1:]) or read_secret_input("Confirmation code from the key-check file: ")
                return vault.challenge_verify(ctx, code, who)
            return vault.challenge_create(ctx, Path(args.out or "/root/paas-recovery"))
        if a == "package":
            with pctl.locked(ctx, "vault"):
                return vault.package(me, ctx, Path(args.out or "/root/paas-recovery"))
        if a == "cleanup":
            if args.delete:
                with pctl.locked(ctx, "vault"):
                    return vault.cleanup_delete(me, ctx, args.delete, who)
            if not args.done:
                st = vault.status(ctx)
                return {"cleanup": st["cleanup"], "retired": st["retired"],
                        "how": "delete these messages in Telegram (search the channel for the given prefix, select, delete), "
                               "then: pctl vault cleanup --done GEN|all"}
            return vault.cleanup_done(ctx, args.done)
    except (vault.VaultError, vault.vr.VaultError) as e:
        raise pctl.PctlError(str(e))
    raise pctl.PctlError(f"unknown vault action {a}")


def vault_human(pctl, action: str, r: dict) -> str | None:
    if action != "status":
        return None
    out = [f"vault (experimental, Telegram): {'configured' if r['configured'] else 'not configured'}"
           + (", connected to a private channel" if r["connected"] else "")]
    out.append(f"  encryption: {r.get('mode') or 'no recipient yet'} (age {r.get('age') or '?'})")
    for x in r["recipients"]:
        out.append(f"  recipient {x['label']}: {x.get('kind', x.get('type'))}, {x.get('chars', '?')} chars, {x['fingerprint']}")
    if r["signer"]:
        out.append(f"  manifest signer: {r['signer']}  (write it down next to your age key)")
    if r["generation"]:
        out.append(f"  generation {r['generation']}: {r['files']} files in {r['volumes']} volumes, {r['bytes']} bytes")
    lp = r.get("last_push") or {}
    if lp:
        out.append(f"  last push: {pctl.iso(lp['ts'])} " + ("ok" if lp.get("ok") else f"FAILED at {lp.get('stage')}: {lp.get('error')}"))
    if r["latest_snapshot"]:
        out.append(f"  newest snapshot in the vault: {r['latest_snapshot']} ({'fresh' if r['fresh'] else 'STALE'})")
    if r["last_check"]:
        c = r["last_check"]
        out.append(f"  last read-back: {pctl.iso(c['ts'])}, {c['checked']} volume(s){' (all)' if c['full'] else ''}, "
                   f"{len(c['bad'])} bad, index: {c.get('index') or c.get('pinned')}")
    ch = r.get("challenge")
    if ch:
        out.append(f"  key check: created {pctl.iso(ch['created'])}, " + (f"verified {pctl.iso(ch['verified']['ts'])}" if ch.get("verified") else "NOT verified yet"))
    f = r.get("forecast") or {}
    if f.get("held_bytes"):
        out.append(f"  channel holds {f['held_bytes']} bytes in {f['messages']} messages" +
                   (f"; about {f['per_day_bytes']} bytes/day, {f['in_365d_bytes']} in a year (nothing is deleted automatically)" if f.get("per_day_bytes") else ""))
    if r.get("last_package"):
        lp2 = r["last_package"]
        out.append(f"  last recovery package: {pctl.iso(lp2['ts'])}, {lp2['bytes']} bytes ({lp2['mode']})"
                   + (f", sha256 {lp2['sha256']}" if lp2.get("sha256") else ""))
    p = r.get("last_proof")
    out.append(f"  recovery proof: {p['at']} gen {p['gen']}, {p['files']} files, restic check {p['check']}" if p
               else "  recovery proof: none yet")
    out += [f"  next: {n}" for n in r["next"]]
    return "\n".join(out)


def access_action(pctl, ctx, args, who: str) -> dict:
    """pctl access: private access providers (docs/access.md). SSH is always there; WireGuard is opt-in."""
    import wgaccess as wa
    st = wa.load()
    a = args.action
    try:
        if a == "status":
            import weblogin as wl
            return {"providers": {"ssh": {"state": "always", "detail": "ssh -L 17070:127.0.0.1:7070, then pctl console"},
                                  "wireguard": wa.status(st),
                                  "web-sign-in": wl.status(wl.load()),
                                  "cloudflare-access": {"state": "applied" if pctl.edge_state(ctx).get("domain") else "not set up"}}}
        if a == "web":
            return access_web(pctl, ctx, args, who)
        if a == "enable":
            old, st = st, wa.configure(st, host=args.host or (f"bridge.{ctx.p['edge_domain']}" if ctx.p.get("edge_domain") else ""),
                              net=args.net, port=args.port, **{**wa.public_endpoints(),
                              **{k: v for k, v in (("endpoint_v4", args.endpoint_v4), ("endpoint_v6", args.endpoint_v6)) if v}})
            done = wa.enable(old, st)
            # the broker reads the host list at start (its front asks it for that list): stopped, the next request
            # starts it with this one, as `pctl access web` does. Up to 0.23 a broker that was running kept answering
            # 421 for the Bridge name on the WireGuard listener until it went idle
            pctl.run(["systemctl", "stop", "paas-console.service", "paas-console-broker.service"], check=False)
            ctx.event("access.enabled", host=st["bridge_host"], port=st["port"], by=who)
            told = [k for k in ("port", "endpoint_v4", "endpoint_v6") if old.get("devices") and old.get(k) != st.get(k)]
            try:
                next_ = "pctl access dns, pctl access tls, then pctl access add <device>"
                at = f"{wa.endpoint(st)}, UDP {st['port']}"
            except wa.AccessError as e:
                at, next_ = None, f"{e}. Then {next_}"
            return {"enabled": True, "devices_connect_to": at, "done": done, "next": next_,
                    **({"tell_the_devices": f"their tunnel's Endpoint is now {at}"} if told and at else {})}
        if a == "disable":
            done = wa.disable(st)
            ctx.event("access.disabled", by=who)
            return {"enabled": False, "done": done}
        if a == "add":
            if not args.name:
                raise pctl.PctlError("pctl access add <device> [--pubkey KEY] [--role read|deploy|admin]")
            if not wa.on():
                raise wa.AccessError("private access is off (pctl access enable)")
            _, server_pub = wa.server_keys()
            priv = None
            if args.pubkey:
                pub = args.pubkey.strip()
            else:
                priv, pub = wa.genkey()
            args.role = args.role or "deploy"
            wa.add_device(st, args.name, pub, args.role, who)
            conf = wa.client_conf(st, server_pub, args.name, priv)      # before anything is kept: it may have no address to name
            path = wa.CLIENT_DIR / f"{args.name}.conf"
            if priv:            # the private key goes to a root-only file, never to stdout or the event log
                wa._write(path, conf, 0o600)
            wa.save(st)
            ctx.event("access.device.added", device=args.name, role=args.role, by=who, key="device" if args.pubkey else "server")
            try:
                done = wa.apply(st)
            except wa.AccessError as e:
                raise wa.AccessError(f"{args.name} is registered{f' and its tunnel is in {path}' if priv else ''}, but {e}")
            if priv:
                return {"device": args.name, "role": args.role, "ip": st["devices"][args.name]["ip"], "done": done,
                        "config_file": str(path), "next": f"copy {path} to the device, import it, then delete it here (shred -u)"}
            return {"device": args.name, "role": args.role, "ip": st["devices"][args.name]["ip"], "done": done,
                    "config": conf}
        if a == "psk":
            if not args.name:
                raise pctl.PctlError("pctl access psk <device>")
            path = wa.set_psk(st, args.name)
            wa.save(st)
            done = wa.apply(st)
            ctx.event("access.device.psk", device=args.name, by=who)
            return {"device": args.name, "done": done, "file": str(path),
                    "next": f"over SSH: cat {path}; paste its PresharedKey line into the [Peer] section of the device's tunnel "
                            f"(Edit tunnel); then shred -u {path}. The device cannot connect until it has the line."}
        if a == "remove":
            wa.remove_device(st, args.name or "")
            with contextlib.suppress(FileNotFoundError):
                (wa.PSK_DIR / (args.name or "")).unlink()
            wa.save(st)
            from console import list_tokens, revoke_tokens
            n = sum(revoke_tokens(ctx.run, t["id"]) for t in list_tokens(ctx.run) if t.get("device") == args.name)
            ctx.event("access.device.removed", device=args.name, by=who, sessions=n)
            done = wa.apply(st)
            return {"removed": args.name, "sessions_revoked": n, "done": done}
        if a == "devices":
            return {"devices": wa.status(st)["devices"]}
        if a == "dns":
            return access_dns(pctl, ctx, st)
        if a == "tls":
            return access_tls(pctl, ctx, st)
        if a in ("acme-auth", "acme-cleanup"):
            return access_acme(pctl, ctx, st, a.removeprefix("acme-"))
        if a == "acme-deploy":
            return access_tls_deploy(pctl, ctx)
    except wa.AccessError as e:
        raise pctl.PctlError(str(e))
    raise pctl.PctlError(f"unknown access action {a}")


def access_web(pctl, ctx, args, who: str) -> dict:
    """pctl access web status | host --host H [--role R] | setup | off | on | unlock (docs/access.md, "Web sign-in").
    The secrets go only to the owner's own terminal and a root-only file; never to stdout JSON or the event log."""
    import weblogin as wl
    from console import list_tokens, revoke_tokens
    st, sub = wl.load(), args.name or "status"

    def reload_console():           # the broker reads the host list at start; the next request starts it again
        pctl.run(["systemctl", "stop", "paas-console.service", "paas-console-broker.service"], check=False)
        if ctx.p.get("direct_https_console"):       # the ingress carries the sign-in host by name (ingress.py)
            import ingress
            if ingress.facts(pctl, ctx)["config"] == "stale":
                pctl.log("warn", "Bridge is published through direct HTTPS: run `sudo pctl ingress --apply` to follow this change")

    def end_sessions() -> int:
        return sum(revoke_tokens(ctx.run, t["id"]) for t in list_tokens(ctx.run) if t.get("web"))

    try:
        if sub == "status":
            return {**wl.status(st), "limits": wl.limits(ctx.run),
                    "sessions": sum(1 for t in list_tokens(ctx.run) if t.get("web")),
                    "listener": "tunnel only (paas-console-public.socket); no open port"}
        import hostclaims
        if args.host and (has := hostclaims.owner(pctl, ctx, args.host, but="Bridge's web sign-in")):
            raise pctl.PctlError(f"{args.host} already belongs to {has}: the sign-in needs a name of its own")
        if sub in ("host", "on"):
            st = wl.configure(st, args.host if sub == "host" else None, args.role)
            wl.save(st)
            reload_console()
            ctx.event("access.web.host", host=st["host"], role=st["role"], by=who)
            return {**wl.status(st), "next": None if wl.ready(st) else "pctl access web setup (in a terminal, over SSH)"}
        if sub == "off":
            st["enabled"] = False
            wl.save(st)
            n = end_sessions()
            reload_console()
            ctx.event("access.web.off", by=who, sessions=n)
            return {**wl.status(st), "sessions_ended": n}
        if sub == "unlock":
            wl.unlock(ctx.run)
            ctx.event("access.web.unlock", by=who)
            return {"unlocked": True, **wl.limits(ctx.run)}
        if sub == "setup":
            return _access_web_setup(pctl, ctx, st, args, who, end_sessions, reload_console)
    except wl.WebLoginError as e:
        raise pctl.PctlError(str(e))
    raise pctl.PctlError("pctl access web status | host --host H [--role R] | setup | off | on | unlock")


def _access_web_setup(pctl, ctx, st: dict, args, who: str, end_sessions, reload_console) -> dict:
    import getpass
    import weblogin as wl
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise pctl.PctlError("setup asks for a password and shows a QR code: run it in a terminal, e.g. "
                        "ssh -t root@<host> pctl access web setup")
    st = wl.configure(st, args.host or st.get("host"), args.role)
    for _ in range(3):
        pw = getpass.getpass(f"New password for web sign-in to {st['host']} (at least {wl.MIN_PASSWORD} characters): ")
        why = wl.check_password_strength(pw)
        if why:
            print(f"  {why}", file=sys.stderr)
            continue
        if getpass.getpass("The same password again: ") != pw:
            print("  the two entries differ", file=sys.stderr)
            continue
        break
    else:
        raise pctl.PctlError("no password set; nothing changed")
    secret = wl.new_secret()
    uri = wl.otpauth_uri(secret, st["host"], pctl.instance_identity(ctx.p).get("name") or "Console")
    print("\nScan this with your authenticator app (Google Authenticator, Microsoft Authenticator, 2FAS, Aegis ...):\n")
    shown = False
    if shutil.which("qrencode"):
        shown = subprocess.run(["qrencode", "-t", "ANSIUTF8", "-m", "2", uri]).returncode == 0
    if not shown:
        print("  (no QR code: install qrencode) add an account by hand with this key:")
    print(f"\n  key: {' '.join(secret[i:i + 4] for i in range(0, len(secret), 4))}   (time-based, 6 digits, 30 s)\n")
    for _ in range(3):
        code = input("Type the 6-digit code the app shows now: ").strip()
        if wl.match_step(secret, code, time.time()) is not None:
            break
        print("  that code does not match; wait for the next one and try again", file=sys.stderr)
    else:
        raise pctl.PctlError("the app's code never matched (is the phone's clock right?); nothing changed")
    st.update(password=wl.hash_password(pw), totp={"secret": secret, "alg": "SHA1", "digits": wl.DIGITS, "period": wl.PERIOD},
              set_up=pctl.iso(), by=who)
    wl.save(st)
    import users as us
    if us.STATE.exists():           # accounts exist: the owner's account gets the new password and code (docs/team.md)
        with us.edit(legacy=st) as db:
            us.set_owner_credentials(db, st["password"], secret, who)
    n = end_sessions()
    wl.unlock(ctx.run)
    reload_console()
    ctx.event("access.web.setup", host=st["host"], role=st["role"], by=who, sessions_ended=n)
    print("\nDone. Clear this terminal now (the QR code above is the second factor): run  clear\n", file=sys.stderr)
    return {**wl.status(st), "open": f"https://{st['host']}/"}


def domain_action(pctl, ctx, action: str, domain: str | None, emails: list[str], who: str) -> dict:
    """Plan / apply / verify the platform domain through the Cloudflare integration. apply also writes the console's public-host
    configuration and starts the tunnel connector. Only the configured domain's zone is touched (domains.plan checks it)."""
    import domains, doors, integrations as ig
    st = pctl.edge_state(ctx)
    ours = (st.get("domain") or ctx.p.get("edge_domain") or "").lower()
    domain = (domain or ours).lower()
    if action == "status":
        return {**st, "domain": domain or None, "tunnel_service": doors.tunnel(pctl)[1] if domain else "not set up"}
    if not domain:
        raise pctl.PctlError("this server has no domain at Cloudflare yet", hint="pctl domain plan DOMAIN --email YOU@DOMAIN shows what it takes")
    try:
        if action == "verify":
            res = domains.verify(domain)
            if domain != ours:                            # a look at another name does not make it this server's
                return {**res, "note": f"not this server's domain ({ours or 'it has none'}): nothing was recorded"}
            pctl.write_atomic(ctx.state / pctl.EDGE_STATE, json.dumps({**st, "domain": domain, "verify": res}, indent=1))
            ctx.event("domain.verified", domain=domain, ok=res["ok"])
            return res
        cfg = ig.load_secret(ctx, "cloudflare")
        if not cfg:
            raise pctl.PctlError("connect Cloudflare first (Bridge > Integrations)")
        ig.register_secrets(pctl, cfg, "cloudflare")
        inst = pctl.instance_identity(ctx.p)
        pl = domains.plan(cfg, domain, emails or st.get("emails") or [], inst["id"], inst["name"], former=st.get("domain") or "")
        pl["loses_sign_in"] = sorted({e.strip().lower() for e in st.get("emails") or []} - set(pl["emails"]))
        if action == "plan":
            return pl
        res = domains.apply(cfg, pl, cfg.get("team_domain", ""), pctl.TUNNEL_TOKEN)
    except domains.DomainError as e:
        raise pctl.PctlError(str(e))
    # domains wrote the token 0400 as whoever runs this (safefs); systemd reads it as root (LoadCredential)
    st = {"domain": domain, "emails": pl["emails"], "tunnel_id": res["tunnel_id"], "applied": pctl.iso(), "by": who,
          "console": {"console_hosts": [f"bridge.{domain}"], "access_team": cfg.get("team_domain", ""),
                      "access_aud": res.get("bridge_aud") or "", "access_admin": pl["emails"]}}
    pctl.write_atomic(ctx.state / pctl.EDGE_STATE, json.dumps(st, indent=1))
    pctl.run(["systemctl", "enable", "paas-tunnel.service"], check=False)
    if res["new_token"] or doors.tunnel(pctl)[0] is False:    # what changed in Cloudflare reaches a connector that runs by itself
        pctl.run(["systemctl", "restart", "paas-tunnel.service"], check=False)
    pctl.run(["systemctl", "stop", "paas-console.service", "paas-console-broker.service"], check=False)   # next request loads the new config
    ctx.event("domain.applied", domain=domain, done=res["done"], by=who)
    for _ in range(15):                                    # it has its first connection after a second or two
        ok, word = doors.tunnel(pctl)
        if ok:
            break
        time.sleep(1)
    return {"domain": domain, "done": res["done"] or ["nothing to change"], "tunnel": word,
            **({"no_longer_signs_in": pl["loses_sign_in"]} if pl["loses_sign_in"] else {}),
            "next": "pctl domain verify (DNS may take a minute)" if ok else "journalctl -u paas-tunnel -n 50, then pctl domain apply again"}
