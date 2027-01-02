"""Single sign-on to Bridge with an OpenID Connect provider (docs/team.md): Google Workspace, Microsoft Entra ID,
Okta, Auth0, Keycloak, Authentik, Zitadel, GitLab and others.

The authorization code flow (OpenID Connect Core 1.0, section 3.1) with PKCE (RFC 7636, S256), a single-use `state`
and `nonce` per sign-in kept on tmpfs for five minutes, and the code exchanged by this server, never the browser.
The ID token is checked here: its signature against the provider's published keys (RS256, ES256 or EdDSA; `none`
and HMAC are refused), issuer, audience (and azp when there are several), expiry, issue time and nonce. Endpoints
come from the provider's discovery document, which must name the same issuer and use https.

SSO only decides who someone is. What they may do comes from their account here: an invited address, an existing
account, or, when the admin allows it, anyone with a verified address at the organisation's own domains (with
the role the admin chose).
"""
from __future__ import annotations

import base64
import functools
import hashlib
import http.client
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from signatures import SignatureError, b64u, jwk_verify, unb64u
import redaction

ALGS = ("RS256", "ES256", "EdDSA")
SCOPES = "openid email profile"
MAX_DOC = 512 * 1024
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_jwks: dict[str, tuple[float, list[dict]]] = {}
_lock = threading.Lock()


class OidcError(Exception):
    pass


class ProviderAway(OidcError):
    """The provider did not answer, or not now. It says nothing about who asked."""


def _https(url: str, what: str) -> str:
    u = urllib.parse.urlsplit(str(url or ""))
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.fragment:
        raise OidcError(f"the provider's {what} must be an https address")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


@functools.cache
def _opener():
    """Made when it is first asked for something: it reads every certificate authority of the system, 28 ms of CPU each time, and most of
    what loads this module fetches nothing."""
    return urllib.request.build_opener(_NoRedirect)


def _open(*a, **k):
    return _opener().open(*a, **k)


def _get_json(url: str, *, data: bytes | None = None, headers: dict | None = None, timeout: int = 10) -> dict:
    req = urllib.request.Request(url, data=data, headers={"Accept": "application/json", "User-Agent": "bridge-sso",
                                                          **(headers or {})})
    try:
        with _open(req, timeout=timeout) as r:
            raw = r.read(MAX_DOC + 1)
    except urllib.error.HTTPError as e:
        body = e.read(4096)
        with_err = ""
        try:
            j = json.loads(body)
            with_err = f": {j['error']} {j.get('error_description') or ''}".rstrip()
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            pass
        raise (ProviderAway if e.code >= 500 else OidcError)(f"the provider answered HTTP {e.code}{with_err}") from e
    except (OSError, http.client.HTTPException) as e:                 # URLError and a timeout are OSErrors
        raise ProviderAway(f"cannot reach the provider: {getattr(e, 'reason', None) or e or type(e).__name__}") from e
    if len(raw) > MAX_DOC:
        raise OidcError("the provider's answer is too large")
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise OidcError("the provider's answer is not JSON") from e
    if not isinstance(doc, dict):
        raise OidcError("the provider's answer is not a JSON object")
    return doc


def discover(issuer: str, fetch=None) -> dict:
    """The provider's endpoints from /.well-known/openid-configuration, checked."""
    fetch = fetch or _get_json
    issuer = _https(str(issuer or "").strip(), "issuer").rstrip("/") if issuer else _https("", "issuer")
    doc = fetch(issuer + "/.well-known/openid-configuration")
    if "{tenantid}" in str(doc.get("issuer", "")).lower():
        raise OidcError("this is Microsoft's multi-tenant address: use https://login.microsoftonline.com/<your tenant ID>/v2.0")
    if str(doc.get("issuer", "")).rstrip("/") != issuer:
        raise OidcError(f"the discovery document names another issuer ({doc.get('issuer')!r})")
    out = {"issuer": doc["issuer"]}
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        out[k] = _https(doc.get(k), k.replace("_", " "))
    algs = doc.get("id_token_signing_alg_values_supported") or ["RS256"]
    if not set(algs) & set(ALGS):
        raise OidcError(f"the provider signs ID tokens with {', '.join(algs)}; this server accepts {', '.join(ALGS)}")
    if "code" not in (doc.get("response_types_supported") or ["code"]):
        raise OidcError("the provider does not offer the authorization code flow")
    auth = doc.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
    out["auth_methods"] = [m for m in auth if m in ("client_secret_basic", "client_secret_post", "none")]
    out["pkce"] = "S256" in (doc.get("code_challenge_methods_supported") or ["S256"])
    return out


def configure(issuer: str, client_id: str, client_secret: str | None, *, label: str | None = None,
              domains: list[str] | None = None, join_role: str | None = None, allow_unverified_email: bool = False,
              fetch=None) -> dict:
    client_id = str(client_id or "").strip()
    if not client_id or len(client_id) > 512 or any(c.isspace() for c in client_id):
        raise OidcError("a client id is needed (from the provider's app registration)")
    if client_secret is not None and (len(client_secret) > 1024 or any(c in client_secret for c in "\r\n")):
        raise OidcError("that client secret cannot be right")
    doms = []
    for d in domains or []:
        d = str(d).strip().lower().lstrip("@")
        if not DOMAIN_RE.match(d):
            raise OidcError(f"{d!r} is not a domain")
        doms.append(d)
    if join_role and join_role not in ("read", "deploy", "admin"):
        raise OidcError("the role for people who join by domain is read, deploy or admin")
    if join_role and not doms:
        raise OidcError("joining without an invitation needs the organisation's domains (--domain)")
    ep = discover(issuer, fetch)
    if not client_secret and "none" not in ep["auth_methods"] and not ep["pkce"]:
        raise OidcError("this provider needs a client secret")
    label = re.sub(r"\s+", " ", str(label or "")).strip()[:40] or _label(ep["issuer"])
    return {"enabled": True, "issuer": ep["issuer"], "client_id": client_id, "client_secret": client_secret or None,
            "label": label, "domains": doms, "join_role": join_role or None,
            "allow_unverified_email": bool(allow_unverified_email), "endpoints": ep}


def _label(issuer: str) -> str:
    host = urllib.parse.urlsplit(issuer).hostname or ""
    for k, v in (("google", "Google"), ("microsoftonline", "Microsoft"), ("okta", "Okta"), ("auth0", "Auth0"),
                 ("gitlab", "GitLab"), ("keycloak", "Keycloak"), ("authentik", "authentik"), ("zitadel", "Zitadel")):
        if k in host or k in issuer:
            return v
    return host


def public(conf: dict) -> dict:
    """What Bridge shows: never the client secret."""
    if not conf.get("enabled"):
        return {"enabled": False}
    return {"enabled": True, "issuer": conf["issuer"], "client_id": conf["client_id"], "label": conf["label"],
            "secret": bool(conf.get("client_secret")), "domains": conf.get("domains") or [],
            "join_role": conf.get("join_role"), "allow_unverified_email": bool(conf.get("allow_unverified_email")),
            "configured": conf.get("configured"), "by": conf.get("by")}


# --------------------------------------------------------------------------------------------- the flow
def pkce() -> tuple[str, str]:
    def pair():
        verifier = b64u(secrets.token_bytes(32))
        return verifier, b64u(hashlib.sha256(verifier.encode()).digest())
    return redaction.clean(pair, lambda made: made)


def authorize_url(conf: dict, redirect_uri: str, state: str, nonce: str, challenge: str, login_hint: str | None = None) -> str:
    q = {"response_type": "code", "client_id": conf["client_id"], "redirect_uri": redirect_uri, "scope": SCOPES,
         "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
    if login_hint:
        q["login_hint"] = login_hint
    ep = conf["endpoints"]["authorization_endpoint"]
    return ep + ("&" if "?" in ep else "?") + urllib.parse.urlencode(q)


def exchange(conf: dict, code: str, redirect_uri: str, verifier: str, fetch=None) -> dict:
    fetch = fetch or _get_json
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "code_verifier": verifier}
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    methods = conf["endpoints"].get("auth_methods") or ["client_secret_basic"]
    secret = conf.get("client_secret")
    if secret and "client_secret_basic" in methods:
        basic = f"{urllib.parse.quote(conf['client_id'], safe='')}:{urllib.parse.quote(secret, safe='')}"
        headers["Authorization"] = "Basic " + base64.b64encode(basic.encode()).decode()
    else:
        form["client_id"] = conf["client_id"]
        if secret:
            form["client_secret"] = secret
    tok = fetch(conf["endpoints"]["token_endpoint"], data=urllib.parse.urlencode(form).encode(), headers=headers)
    if not isinstance(tok.get("id_token"), str):
        raise OidcError("the provider sent no ID token")
    return tok


def _keys(conf: dict, refresh: bool, fetch=None) -> list[dict]:
    fetch = fetch or _get_json
    uri = conf["endpoints"]["jwks_uri"]
    with _lock:
        at, keys = _jwks.get(uri, (0.0, []))
    if refresh and time.time() - at > 60 or not keys or time.time() - at > 3600:
        keys = [k for k in fetch(uri).get("keys") or [] if isinstance(k, dict)]      # not under the lock: it may take its time
        with _lock:
            _jwks[uri] = (time.time(), keys)
    return keys


def verify_id_token(conf: dict, token: str, nonce: str, now: float | None = None, fetch=None) -> dict:
    parts = (token or "").split(".")
    if len(parts) != 3 or len(token) > 16384:
        raise OidcError("malformed ID token")
    try:
        header, claims, sig = json.loads(unb64u(parts[0])), json.loads(unb64u(parts[1])), unb64u(parts[2])
    except (ValueError, RecursionError, SignatureError) as e:
        raise OidcError("malformed ID token") from e
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise OidcError("malformed ID token")
    alg = header.get("alg")
    if alg not in ALGS:
        raise OidcError(f"ID token signed with {alg!r}: not accepted")
    msg = f"{parts[0]}.{parts[1]}".encode()

    def candidates(keys):
        return [k for k in keys if (not header.get("kid") or k.get("kid") == header["kid"])
                and k.get("use", "sig") == "sig" and k.get("alg", alg) == alg]
    ok = any(jwk_verify(k, alg, msg, sig) for k in candidates(_keys(conf, False, fetch)))
    if not ok:     # keys rotate: fetch once more
        ok = any(jwk_verify(k, alg, msg, sig) for k in candidates(_keys(conf, True, fetch)))
    if not ok:
        raise OidcError("the ID token's signature does not verify")
    now = time.time() if now is None else now
    if claims.get("iss") != conf["issuer"]:
        raise OidcError("ID token from another issuer")
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if conf["client_id"] not in auds:
        raise OidcError("ID token for another application")
    if len(auds) > 1 and claims.get("azp") != conf["client_id"]:
        raise OidcError("ID token for several applications, not authorised for this one")
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - 60:
        raise OidcError("the ID token has expired")
    if isinstance(claims.get("iat"), (int, float)) and claims["iat"] > now + 300:
        raise OidcError("the ID token was issued in the future: check this server's clock")
    if not isinstance(claims.get("nonce"), str) or not secrets.compare_digest(claims["nonce"], nonce):
        raise OidcError("the ID token answers another sign-in")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise OidcError("the ID token names nobody")
    return claims


def identity(conf: dict, claims: dict) -> dict:
    """Who signed in: the provider's subject, and an email address when the provider vouches for it."""
    email = claims.get("email")
    verified = claims.get("email_verified")
    if verified is None and urllib.parse.urlsplit(claims["iss"]).hostname == "login.microsoftonline.com":
        # Microsoft Entra ID sends no email_verified; its optional claim xms_edov says the domain's owner verified it
        verified = claims.get("xms_edov") in (True, "true", "1", 1) or None
    vouched = verified is True or verified == "true"                      # the provider itself says so
    verified = vouched or (verified is None and conf.get("allow_unverified_email"))
    if not (isinstance(email, str) and "@" in email):
        email, verified, vouched = None, False, False
    hd = claims.get("hd")
    return {"iss": claims["iss"], "sub": claims["sub"], "email": email, "email_verified": bool(verified),
            "email_vouched": bool(vouched),
            "name": str(claims.get("name") or "")[:80], "hd": hd.lower() if isinstance(hd, str) else None}


def domain_allowed(conf: dict, who: dict) -> bool:
    """Does the organisation vouch for this identity's address? Its domain is one of the configured ones, and for
    Google the account belongs to that Workspace domain (the hd claim): a personal Google account created with a work
    address carries no hd and keeps working after its owner leaves the organisation."""
    # only an address the provider itself vouches for: --allow-unverified-email may open an invitation for the
    # invited address, never take over an existing account or join by domain
    email = who.get("email") if who.get("email_vouched", who.get("email_verified")) and who.get("email_verified") else None
    if not email:
        return False
    domain = email.rpartition("@")[2].lower()
    if domain not in (conf.get("domains") or []):
        return False
    if urllib.parse.urlsplit(str(who.get("iss") or "")).hostname == "accounts.google.com":
        return who.get("hd") == domain
    return True
