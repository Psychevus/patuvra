#!/usr/bin/env python3
"""Builds without a Dockerfile, for real: sample apps of every recipe, built with Docker and run the way the platform
runs them (uid 10001, read-only root, /tmp on tmpfs, no capabilities), then asked for a page and for their health.

    python3 tests/realistic/recipe_builds.py [--only next,vite,...] [--keep] [--mirror HOST] [--ca FILE]
                                              [--proxy URL] [--workdir DIR]

Needs Docker with Buildx and the tools that write each sample's lockfile (npm, pnpm, yarn, uv, poetry); a sample
whose tool is missing is skipped. On a host that reaches the internet through a TLS-inspecting proxy:
--proxy (build steps use the host network and these proxy settings), --ca (the proxy's CA bundle, added to every
build stage) and --mirror (a registry mirror with the same digests, for example mirror.gcr.io). Those three only
change the copy that is built, never the recipe. Prints one JSON line per sample and a summary; exit 1 on a failure.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import recipes  # noqa: E402

SAY = "patuvra-recipe-ok"
APPS: dict[str, dict] = {
    "next": {"tool": ["npm", "install", "--package-lock-only", "--no-audit", "--no-fund"], "files": {
        "package.json": json.dumps({"name": "n", "private": True, "scripts": {"build": "next build", "start": "next start"},
                                    "dependencies": {"next": "15.5.4", "react": "19.1.1", "react-dom": "19.1.1"}}),
        "next.config.mjs": "export default { output: 'standalone' };\n",
        "app/layout.js": "export default function L({children}){return <html><body>{children}</body></html>}\n",
        "app/page.js": f"export const dynamic = 'force-dynamic';\nexport default function P(){{return <p>{SAY}</p>}}\n"},
        "expect": "Next.js (standalone server)"},
    "vite": {"tool": ["pnpm", "install", "--lockfile-only"], "files": {
        "package.json": json.dumps({"name": "v", "private": True, "type": "module", "packageManager": "pnpm@10.28.0",
                                    "scripts": {"dev": "vite", "build": "vite build"},
                                    "devDependencies": {"vite": "7.1.5"}}),
        "index.html": f"<!doctype html><html><body><div id=a>{SAY}</div><script type=module src=/main.js></script></body></html>\n",
        "main.js": "document.getElementById('a').dataset.ok = '1';\n"}, "expect": "Vite (static, served by Caddy)",
        "spa": "/some/client/route"},
    "express": {"tool": ["yarn", "install", "--ignore-scripts", "--non-interactive"], "files": {
        "package.json": json.dumps({"name": "e", "private": True, "scripts": {"start": "node server.js"},
                                    "dependencies": {"express": "5.1.0"}}),
        "server.js": "const app = require('express')();\n"
                     f"app.get('/', (q, r) => r.send('{SAY}'));\n"
                     "app.listen(process.env.PORT, '0.0.0.0');\n"}, "expect": "Node.js (yarn start)"},
    "fastapi": {"tool": ["uv", "lock"], "files": {
        "pyproject.toml": "[project]\nname = \"f\"\nversion = \"0.1.0\"\nrequires-python = \">=3.12\"\n"
                          "dependencies = [\"fastapi==0.118.0\", \"uvicorn==0.37.0\"]\n",
        "app/__init__.py": "",
        "app/main.py": "from fastapi import FastAPI\napp = FastAPI()\n\n" + f"@app.get('/')\ndef root():\n    return '{SAY}'\n"},
        "expect": "FastAPI (uvicorn)"},
    "django": {"tool": None, "files": {
        "requirements.txt": "Django==5.2.7\n",
        "manage.py": "import os, sys\nif __name__ == '__main__':\n"
                     "    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'site_.settings')\n"
                     "    from django.core.management import execute_from_command_line\n"
                     "    execute_from_command_line(sys.argv)\n",
        "site_/__init__.py": "",
        "site_/settings.py": "SECRET_KEY = 'x'\nDEBUG = False\nALLOWED_HOSTS = ['*']\nROOT_URLCONF = 'site_.urls'\n"
                             "INSTALLED_APPS = ['django.contrib.staticfiles']\nSTATIC_URL = '/static/'\n"
                             "STATIC_ROOT = '/app/staticfiles'\nDATABASES = {}\n",
        "site_/urls.py": "from django.http import HttpResponse\nfrom django.urls import path\n"
                         f"urlpatterns = [path('', lambda r: HttpResponse('{SAY}'))]\n",
        "site_/wsgi.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'site_.settings')\n"
                         "from django.core.wsgi import get_wsgi_application\napplication = get_wsgi_application()\n"},
        "expect": "Django (gunicorn)"},
    "flask": {"tool": ["poetry", "lock"], "files": {
        "pyproject.toml": "[project]\nname = \"fl\"\nversion = \"0.1.0\"\nrequires-python = \">=3.12,<4\"\n"
                          "dependencies = [\"flask==3.1.2\"]\n\n[tool.poetry]\npackage-mode = false\n",
        "app.py": "from flask import Flask\napp = Flask(__name__)\n\n" + f"@app.get('/')\ndef root():\n    return '{SAY}'\n"},
        "expect": "Flask (gunicorn)"},
    "go": {"tool": None, "files": {
        "go.mod": "module example.com/hello\n\ngo 1.24\n",
        "cmd/hello/main.go": "package main\n\nimport (\n\t\"net/http\"\n\t\"os\"\n)\n\nfunc main() {\n"
                             f"\thttp.HandleFunc(\"/\", func(w http.ResponseWriter, r *http.Request) {{ w.Write([]byte(\"{SAY}\")) }})\n"
                             "\thttp.ListenAndServe(\"0.0.0.0:\"+os.Getenv(\"PORT\"), nil)\n}\n",
        "internal/x/x.go": "package x\n"}, "expect": "Go"},
    "rust": {"tool": ["cargo", "generate-lockfile", "--offline"], "files": {
        "Cargo.toml": "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        "src/main.rs": "use std::io::{Read, Write};\nuse std::net::TcpListener;\nfn main() {\n"
                       "    let port = std::env::var(\"PORT\").unwrap_or(\"8080\".into());\n"
                       "    let l = TcpListener::bind(format!(\"0.0.0.0:{}\", port)).unwrap();\n"
                       "    for s in l.incoming() { let mut s = s.unwrap(); let mut b = [0u8; 1024]; let _ = s.read(&mut b);\n"
                       f"        let _ = s.write_all(b\"HTTP/1.0 200 OK\\r\\nContent-Length: {len(SAY)}\\r\\n\\r\\n{SAY}\"); }}\n}}\n"},
        "expect": "Rust"},
    "astro": {"tool": ["npm", "install", "--package-lock-only", "--no-audit", "--no-fund"], "files": {
        "package.json": json.dumps({"name": "a", "private": True, "type": "module",
                                    "scripts": {"dev": "astro dev", "build": "astro build"}, "dependencies": {"astro": "7.5.0"}}),
        "astro.config.mjs": "import { defineConfig } from 'astro/config';\nexport default defineConfig({});\n",
        "src/pages/index.astro": f"<html><body><p>{SAY}</p></body></html>\n",
        "src/pages/about.astro": "<html><body><p>about</p></body></html>\n"}, "expect": "Astro (static, served by Caddy)",
        "page": "/about"},
    "sveltekit": {"tool": ["npm", "install", "--package-lock-only", "--no-audit", "--no-fund"], "files": {
        "package.json": json.dumps({"name": "s", "private": True, "type": "module",
                                    "scripts": {"dev": "vite dev", "build": "vite build"},
                                    "devDependencies": {"@sveltejs/kit": "3.5.2", "@sveltejs/adapter-node": "6.0.7",
                                                        "@sveltejs/vite-plugin-svelte": "7.3.3", "svelte": "5.60.2",
                                                        "vite": "8.4.2"}}),
        "vite.config.js": "import { sveltekit } from '@sveltejs/kit/vite';\nimport adapter from '@sveltejs/adapter-node';\n"
                          "import { defineConfig } from 'vite';\n"
                          "export default defineConfig({ plugins: [sveltekit({ adapter: adapter() })] });\n",
        "src/app.html": "<!doctype html><html><head>%sveltekit.head%</head><body><div>%sveltekit.body%</div></body></html>\n",
        "src/routes/+page.svelte": f"<p>{SAY}</p>\n"}, "expect": "SvelteKit (Node adapter)"},
    "nuxt": {"tool": ["npm", "install", "--package-lock-only", "--no-audit", "--no-fund"], "files": {
        "package.json": json.dumps({"name": "nx", "private": True, "type": "module",
                                    "scripts": {"dev": "nuxt dev", "build": "nuxt build"},
                                    "dependencies": {"nuxt": "4.7.1", "vue": "3.5.47"}}),
        "nuxt.config.ts": "export default defineNuxtConfig({ telemetry: false });\n",
        "app/app.vue": f"<template><p>{SAY}</p></template>\n"}, "expect": "Nuxt (Nitro server)"},
    "static": {"tool": None, "files": {"index.html": f"<!doctype html><title>t</title><p>{SAY}</p>\n",
                                       "about.html": "<!doctype html><p>about</p>\n"},
               "expect": "Static site (served by Caddy)", "page": "/about"},
}


def sh(args: list[str], cwd: Path | None = None, timeout: int = 1800, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)


def prepare(name: str, spec: dict, work: Path) -> Path:
    d = work / name / "src"
    if d.exists():
        shutil.rmtree(d)
    for rel, text in spec["files"].items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text)
    if spec["tool"]:
        p = sh(spec["tool"], cwd=d, timeout=900)
        if p.returncode != 0:
            raise RuntimeError(f"{spec['tool'][0]}: {(p.stderr or p.stdout)[-400:]}")
        shutil.rmtree(d / "node_modules", ignore_errors=True)
    return d


def localize(dockerfile: str, mirror: str | None, ca: bool) -> str:
    """Only for this test host: images from a mirror (same digests), the proxy's CA in every stage."""
    out = []
    for line in dockerfile.splitlines():
        if mirror:
            line = re.sub(r"(FROM|--from=)docker\.io/", rf"\g<1>{mirror}/", line)
        out.append(line)
        if ca and line.startswith("FROM ") and "caddy" not in line and "distroless" not in line:
            out.append("COPY --from=recipe test-ca.crt /etc/ssl/test-ca.crt")
            out.append("ENV NODE_EXTRA_CA_CERTS=/etc/ssl/test-ca.crt SSL_CERT_FILE=/etc/ssl/test-ca.crt "
                       "PIP_CERT=/etc/ssl/test-ca.crt REQUESTS_CA_BUNDLE=/etc/ssl/test-ca.crt "
                       "CARGO_HTTP_CAINFO=/etc/ssl/test-ca.crt UV_NATIVE_TLS=1")
    return "\n".join(out) + "\n"


def build_and_run(name: str, spec: dict, src: Path, args) -> dict:
    p = recipes.plan(recipes.DirTree(src))
    if p["label"] != spec["expect"]:
        return {"ok": False, "detail": f"recipe {p['label']!r}, expected {spec['expect']!r}"}
    rdir = src.parent / "recipe"
    shutil.rmtree(rdir, ignore_errors=True)
    rdir.mkdir()
    for f, text in p["files"].items():
        (rdir / f).write_text(localize(text, args.mirror, bool(args.ca)) if f == "Dockerfile" else text)
    if args.ca:
        shutil.copy(args.ca, rdir / "test-ca.crt")
    tag = f"patuvra-recipe-test/{name}:latest"
    cmd = ["docker", "buildx", "build", "--load", "-t", tag, "-f", str(rdir / "Dockerfile"),
           "--build-context", f"recipe={rdir}", "--build-arg", "REVISION=test"]
    if args.proxy:
        cmd += ["--network", "host", "--build-arg", f"HTTPS_PROXY={args.proxy}", "--build-arg", f"https_proxy={args.proxy}",
                "--build-arg", f"NO_PROXY={os.environ.get('no_proxy', '')}", "--build-arg", f"no_proxy={os.environ.get('no_proxy', '')}"]
    t = time.time()
    b = sh(cmd + [str(src)], timeout=2400)
    took = round(time.time() - t)
    (src.parent / "build.log").write_text(b.stdout + b.stderr)
    if b.returncode != 0:
        tail = [l for l in (b.stderr or "").splitlines() if l.strip()][-6:]
        return {"ok": False, "detail": f"build failed after {took}s: " + " | ".join(tail)[-600:]}
    size = sh(["docker", "image", "inspect", "-f", "{{.Size}}", tag]).stdout.strip()
    port = p["port"]
    cname = f"patuvra-recipe-{name}"
    sh(["docker", "rm", "-f", cname])
    hc = recipes.healthcheck(p, port, "/")
    run = ["docker", "run", "-d", "--name", cname, "--user", "10001:10001", "--read-only", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:size=64m,uid=10001,gid=10001",
           "-e", f"PORT={port}", "-p", f"127.0.0.1::{port}", tag]
    r = sh(run)
    if r.returncode != 0:
        return {"ok": False, "detail": f"run failed: {r.stderr[-300:]}"}
    host_port = sh(["docker", "port", cname, str(port)]).stdout.strip().split(":")[-1]
    body, health, last = "", None, ""
    for _ in range(60):
        time.sleep(1)
        try:
            body = urllib.request.urlopen(f"http://127.0.0.1:{host_port}{spec.get('page', '/')}", timeout=3).read().decode()
            break
        except Exception as e:  # noqa: BLE001 - still starting
            last = str(e)
    h = sh(["docker", "exec", cname, *hc[1:]])
    health = h.returncode == 0
    spa_ok = True
    if spec.get("spa"):
        try:
            spa_ok = SAY in urllib.request.urlopen(f"http://127.0.0.1:{host_port}{spec['spa']}", timeout=3).read().decode()
        except Exception:  # noqa: BLE001
            spa_ok = False
    logs = sh(["docker", "logs", "--tail", "20", cname])
    if not args.keep:
        sh(["docker", "rm", "-f", cname])
    want = SAY if spec.get("page") is None else "about"
    ok = want in body and health and spa_ok
    return {"ok": ok, "detail": f"{p['label']}, built in {took}s, {int(size) // 1_000_000 if size.isdigit() else '?'} MB; "
            f"page {'ok' if want in body else 'MISSING: ' + (body[:80] or last[:120])}; health check "
            f"{'ok' if health else 'FAILED: ' + (h.stderr or h.stdout)[-160:]}" + ("" if spa_ok else "; SPA fallback FAILED")
            + ("" if ok else f"; logs: {(logs.stdout + logs.stderr)[-300:]}")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--mirror")
    ap.add_argument("--ca")
    ap.add_argument("--proxy")
    ap.add_argument("--workdir")
    args = ap.parse_args()
    work = Path(args.workdir or tempfile.mkdtemp(prefix="recipe-builds-"))
    names = args.only.split(",") if args.only else list(APPS)
    fails = 0
    for name in names:
        spec = APPS[name]
        if spec["tool"] and not shutil.which(spec["tool"][0]):
            print(json.dumps({"sample": name, "ok": None, "detail": f"skipped: {spec['tool'][0]} is not installed"}))
            continue
        try:
            src = prepare(name, spec, work)
            res = build_and_run(name, spec, src, args)
        except Exception as e:  # noqa: BLE001 - one sample's failure must not hide the others
            res = {"ok": False, "detail": f"{type(e).__name__}: {e}"[:600]}
        fails += res["ok"] is False
        print(json.dumps({"sample": name, **res}), flush=True)
    print(json.dumps({"summary": True, "failed": fails, "workdir": str(work)}))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
