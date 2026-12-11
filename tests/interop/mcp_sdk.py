"""Interop check: the official MCP Python SDK against the real console broker, through the whole OAuth flow
(discovery, dynamic registration, PKCE, consent in Bridge, iss, token), in the current protocol and in the
initialize-based one. Not part of the unit tests: it binds 127.0.0.1:443 and needs name resolution.

    pip install mcp            # 2.3 or later
    D=$(mktemp -d); openssl req -x509 -newkey rsa:2048 -nodes -keyout $D/key.pem -out $D/cert.pem -days 1 \
      -subj /CN=mcp.example.org -addext subjectAltName=DNS:mcp.example.org,DNS:bridge.example.org
    cat /etc/ssl/certs/ca-certificates.crt $D/cert.pem > $D/bundle.pem
    echo "127.0.0.1 mcp.example.org bridge.example.org" | sudo tee -a /etc/hosts
    sudo MCP_INTEROP_CERTS=$D python3 tests/interop/mcp_sdk.py
"""
import asyncio
import importlib.util
import json
import os
import ssl
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

CERTS = os.environ.get("MCP_INTEROP_CERTS", "/tmp/interop")

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", REPO / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import console  # noqa: E402
import mcpremote as mr  # noqa: E402

tmp = tempfile.mkdtemp()
conf = Path(tmp) / "platform.toml"
conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nmemory_budget = "1g"\ndomain = "poc.test"\n')
os.environ["PAAS_CONFIG"] = str(conf)
os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(tmp) / "nodaemon.json")
(Path(tmp) / "state").mkdir()
real = pctl.Ctx
pctl.Ctx = lambda path=None: real(conf)
mr.configure(pctl, pctl.Ctx(), enabled=True, host_name="mcp.example.org", bridge="https://bridge.example.org", role="deploy", who="interop")
broker = console.Broker(pctl, None, set())
cfg = broker.front_config()
srv = ThreadingHTTPServer(("127.0.0.1", 443), console._http_handler(lambda req, conn=None: broker.handle(req), lambda: cfg, REPO / "console", lambda: None,
                                                                 lambda *a: None))
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sctx.load_cert_chain(CERTS + "/cert.pem", CERTS + "/key.pem")
srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
os.environ["SSL_CERT_FILE"] = CERTS + "/bundle.pem"
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "mcp.example.org,bridge.example.org,127.0.0.1"

from mcp.client.auth import OAuthClientProvider, TokenStorage  # noqa: E402
from mcp.client.client import Client  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata  # noqa: E402
import httpx2  # noqa: E402

state = {}


class Mem(TokenStorage):
    def __init__(self):
        self.t = self.c = None
    async def get_tokens(self): return self.t
    async def set_tokens(self, t): self.t = t
    async def get_client_info(self): return self.c
    async def set_client_info(self, c): self.c = c


async def redirect(url: str):
    """The 'browser': open the authorize URL, land on Bridge's consent screen, approve as a deploy session."""
    async with httpx2.AsyncClient(verify=ssl.create_default_context(cafile=CERTS + "/bundle.pem")) as h:
        r = await h.get(url)
    assert r.status_code == 302, (r.status_code, r.text)
    loc = r.headers["location"]
    assert loc.startswith("https://bridge.example.org/#/authorize/"), loc
    pid = loc.rsplit("/", 1)[1]
    req = broker.mcp.bridge_request(pid, {"role": "deploy"})
    print("consent screen:", json.dumps({k: req[k] for k in ("client", "verified_host", "redirect_host", "scope", "may")}))
    res = broker.mcp.bridge_decide(pid, True, "deploy", {"role": "deploy"}, "console:interop")
    q = parse_qs(urlsplit(res["redirect"]).query)
    state["code"], state["state"], state["iss"] = q["code"][0], q.get("state", [None])[0], q["iss"][0]
    print("redirect back carries iss:", q.get("iss"))


async def callback():
    return AuthorizationCodeResult(code=state["code"], state=state["state"], iss=state["iss"])


async def main():
    store = Mem()
    for mode in ("auto", "legacy"):
        auth = OAuthClientProvider("https://mcp.example.org/mcp",
                                   OAuthClientMetadata(client_name="SDK interop", redirect_uris=["http://127.0.0.1:33418/callback"],
                                                       grant_types=["authorization_code", "refresh_token"], response_types=["code"],
                                                       token_endpoint_auth_method="none"),
                                   store, redirect_handler=redirect, callback_handler=callback)
        async with httpx2.AsyncClient(auth=auth, verify=ssl.create_default_context(cafile=CERTS + "/bundle.pem"),
                                      timeout=20) as h:
            async with Client(streamable_http_client("https://mcp.example.org/mcp", http_client=h), mode=mode) as c:
                tools = await c.list_tools()
                print(mode, "protocol:", getattr(c._session, "protocol_version", "?"), "tools:", len(tools.tools),
                      sorted(t.name for t in tools.tools)[:4], "...")
                r = await c.call_tool("readiness", {})
                print(mode, "readiness isError:", r.is_error, "text starts:", r.content[0].text[:60].replace("\n", " "))
    print("grants:", [(g["client"], g["role"], g["calls"]) for g in broker.mcp.grants()])


asyncio.run(main())
srv.shutdown()
