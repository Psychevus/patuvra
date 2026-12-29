"""What is secret in a Docker Compose file that is imported, and where the value of each secret comes from (composeimport.py).

`${DB_PASSWORD:-changeme}` means that somebody picks a password, and the import does: what only the parts of the app tell each other gets a new random
value. Anything else stays as the file has it, for a random value would be wrong there: an address, a key that a provider issues, a certificate.
Up to 0.26 every variable whose name looked like a secret got a random value, REDIS_URL and SMTP_HOST too, and the app found nothing there."""
from __future__ import annotations

import base64
import re
import secrets as _secrets

from composevars import DEEPEST, MARK, MARK_RE

MORE_SECRET_RE = re.compile(r"(PASS|PWD|_PW|(^|_)AUTH)$|PASS_|_PASS|SALT|SIGNING|ENCRYPT|AUTH_KEY|ACCESS_KEY|LICENSE_KEY", re.I)
# a name that holds one of those words and is still none: what a browser gets, who somebody is, where something is, whether it is on
PLAIN_RE = re.compile(r"^(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC)_|"
                      r"(PUBLIC_?KEY|_?ID|USER(NAME)?|LOGIN|EMAILS?|HOSTS?|HOSTNAMES?|PORTS?|ADDRESS|DOMAINS?|REGION|BUCKET|ENDPOINT|TRANSPORT|SERVICE|SELECTOR|SECURE|"
                      r"DISABLED?|ENABLED?|REQUIRED|SIGN_?(IN|UP)|LENGTH|ALGORITHM|ALGO|EXPIRY|EXPIRES(_IN)?|EXPIRATION|LIFETIME|LIFESPAN|DURATION|INTERVAL|"
                      r"LIMIT|ROUNDS|POLICY|STYLE|VERSION|TYPE|FORMAT|TLS|SSL)$", re.I)
SAYS_NOTHING = frozenset(("yes", "no", "true", "false", "on", "off", "0", "1", "null", "none"))   # MYSQL_ALLOW_EMPTY_PASSWORD: "yes" is no password
ADDRESS_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^/?#@\s:]*:([^/?#@\s]+)@")                  # scheme://user:PASSWORD@host
# whatever its name says, a random value cannot be one of these
NEVER_RE = re.compile(r"(URLS?|URI|DSN|CONN(ECTION)?(_?STR(ING)?)?|PRIVATE_?KEY|PASSPHRASE|CERT\w*|PEM|TLS_KEY|SSL_KEY|LICEN[SC]E(_?KEY)?)$", re.I)
# and somebody else issues these: a random value switches a provider on that then refuses the app
OUTSIDE_RE = re.compile(r"(^|_)(SMTP|E?MAIL|IMAP|MAILGUN|SENDGRID|POSTMARK|MANDRILL|MAILCHANNELS|RESEND|SES|AWS|S3|R2|GCS|GCP|AZURE|GOOGLE|GITHUB|GITLAB|BITBUCKET|"
                        r"FACEBOOK|TWITTER|LINKEDIN|APPLE|MICROSOFT|DISCORD|SLACK|TELEGRAM|TWILIO|STRIPE|PAYPAL|OPENAI|ANTHROPIC|GEMINI|MISTRAL|HUGGINGFACE|LDAP|OIDC|"
                        r"OAUTH2?|SAML|OKTA|AUTH0|SENTRY|POSTHOG|AXIOM|DATADOG|NEWRELIC|CLOUDFLARE|CLOUDINARY|RE?CAPTCHA|HCAPTCHA|TURNSTILE|MAXMIND|UNSPLASH|PUSHER|VAPID|"
                        r"PROVIDER|REG)_|(API_?KEY|CLIENT_SECRET|ACCESS_KEY|ACCESS_TOKEN|WEBHOOK\w*)$", re.I)
STRONG_RE = re.compile(r"(PASS(WORD|WD)?|PWD|_PW|SECRET|SECRET_KEY(_BASE)?|ENCRYPTION_KEY|APP_KEY|SALT)$", re.I)
HOW_TO_RE = re.compile(r"rand\s+-(hex|base64)\s+(\d{1,3})")                                          # ${KEY:?run openssl rand -hex 32}


def is_secret(name: str) -> bool:
    import onboarding
    return bool(onboarding.SECRET_RE.search(name) or MORE_SECRET_RE.search(name)) and not (onboarding.NOT_SECRET_RE.search(name) or PLAIN_RE.search(name))


def password_in(text: str | None) -> bool:
    """An address with a password in it, that is not a variable."""
    return any(MARK_RE.sub("", m.group(1)) for m in ADDRESS_RE.finditer(text or ""))


def literal(setting: str, text: str) -> bool:
    """Whether a setting without a variable holds a secret as plain text."""
    if password_in(text):
        return True
    if "://" in text:                              # an address says who and where; a webhook's and a Sentry one are keys as a whole
        return "@" in text or bool(re.search(r"WEBHOOK", setting, re.I))
    return bool(text) and is_secret(setting) and not text.startswith(("/", "./")) and text.lower() not in SAYS_NOTHING


def hidden(setting: str, text: str) -> list[str]:
    """The variables of a setting that are secret because of where they stand: the password of an address, or the whole of a setting that is one."""
    used = MARK_RE.findall(text)
    if places := [m.span(1) for m in ADDRESS_RE.finditer(text)]:
        return [m.group(1) for m in MARK_RE.finditer(text) if any(a <= m.start() and m.end() <= b for a, b in places)]
    if not used or "://" in text or not is_secret(setting):
        return []
    return used if MARK.format(used[0]) == text or not any(is_secret(u) for u in used) else []


def sources(rows: dict[str, dict], shared: set, literals: set) -> None:
    """Says of every secret variable where its value comes from: rows[name]["origin"] is "given", "made", "default" or "none", and `group` names those that
    get one value together. `rows`: {name: {"default", "given"}}. `shared`: what services tell each other. `literals`: secrets the file holds as text."""
    for name, r in rows.items():
        d = r["default"] or ""
        ours = name in shared or not OUTSIDE_RE.search(name)
        if r["given"]:
            r["origin"] = "given"
        elif d and (MARK_RE.search(d) or "://" in d or d.startswith(("/", "./")) or NEVER_RE.search(name) or not ours or d in literals):
            r["origin"] = "default"
        elif d or not NEVER_RE.search(name) and (name in shared or ours and (r["default"] is None or bool(STRONG_RE.search(name)))):
            r["origin"] = "made"
        else:
            r["origin"] = "none"
        r["group"] = d or name
    # one default in two places is one secret of the file: a database's password, and the same one in the address that an app is given
    leads: dict[str, str] = {}
    for name in sorted(rows, key=lambda n: (rows[n]["origin"] != "given", bool(OUTSIDE_RE.search(n)), n)):
        if rows[name]["origin"] in ("given", "made") and rows[name]["default"]:
            leads.setdefault(rows[name]["default"], name)
    for name, r in rows.items():
        d = r["default"] or ""
        if r["origin"] != "given" and d in leads and leads[d] != name:
            r.update(origin="made", like=leads[d])
        elif r["origin"] == "default":
            r["default"] = ADDRESS_RE.sub(lambda m: m.group().replace(f":{m.group(1)}@", f":{MARK.format(leads[m.group(1)])}@") if m.group(1) in leads else m.group(), d)


def made(default: str | None, says: str = "") -> str:
    """A new random value in the shape that the file shows: as many hex digits as its default has, a Laravel key, what the command in its message makes."""
    if default and re.fullmatch(r"([0-9a-fA-F]{2}){16,64}", default):
        return _secrets.token_hex(len(default) // 2)
    how = HOW_TO_RE.search(says or "")
    size = max(16, min(128, int(how.group(2)))) if how else 32
    if how and how.group(1) == "hex":
        return _secrets.token_hex(size)
    if how or (default or "").startswith("base64:"):
        while True:                                # it may stand in an address: neither '+' nor '/'
            value = base64.b64encode(_secrets.token_bytes(size)).decode()
            if not set(value) & set("+/"):
                return value if how else "base64:" + value
    while True:                                    # what asks for a capital, a small letter and a digit gets them, and no command takes it for an option
        value = _secrets.token_urlsafe(24)
        if value[0].isalnum() and value[-1].isalnum() and re.search("[a-z]", value) and re.search("[A-Z]", value) and re.search("[0-9]", value):
            return value


def filled(templates: dict[str, str], rows: dict[str, dict], given: dict[str, str]) -> dict[str, str]:
    """{secret: its value}: the text of each with the values of its variables. One that is made is made once, for every place it stands in."""
    done: dict[str, str] = {}

    def value(name: str, depth: int = 0) -> str:
        r = rows.get(name) or {}
        if depth > DEEPEST:
            return ""
        if given.get(name) or r.get("kind") != "secret":
            return given.get(name) or r.get("value") or ""
        if r.get("origin") == "made":
            if lead := r.get("like"):
                return value(lead, depth + 1)
            return done.setdefault(r["group"], made(r["default"], r.get("says") or ""))
        return MARK_RE.sub(lambda m: value(m.group(1), depth + 1), r["default"] or "") if r.get("origin") == "default" else ""
    return {key: MARK_RE.sub(lambda m: value(m.group(1)), text) for key, text in templates.items()}
