# Team accounts

Bridge can be shared with the people you work with. Each person has their own account, their own role and
their own ways to sign in, and everything they do is recorded under their name. Accounts live on the web
sign-in address ([access.md](access.md#web-sign-in-opt-in-public)); SSH and WireGuard access are unchanged.

- **Accounts and roles.** `read` sees everything, `deploy` also ships and rolls back, `admin` also changes
  settings, people and keys. The web sign-in role (`pctl access web host --role`) is a ceiling: nobody signs
  in on that address with more than it allows.
- **Invitations.** An admin invites an email address with a role. The person opens the link once, chooses
  how they sign in and their account exists. A link works for 3 days by default (1 to 14).
- **Ways to sign in,** in order of strength:
  - **Passkeys** (WebAuthn): Touch ID, Windows Hello, Android, iCloud Keychain, 1Password or a security key.
    Phishing-resistant, nothing to type, up to 10 per person.
  - **Single sign-on** (OpenID Connect) through your organisation's provider: Google Workspace, Microsoft
    Entra ID, Okta, Keycloak, Authentik, Zitadel or any other standard provider.
  - **Password and a one-time code** from an authenticator app, for people who cannot use the other two.
- **No passwords by email, no shared admin login.** Bridge never sends a message on its own: you hand the
  invitation link to the person yourself, over a channel you trust.

## Getting started

Turn on the web sign-in address first ([access.md](access.md#web-sign-in-opt-in-public)), then invite
yourself, or keep the password and code you already set up: the owner of an installation from before
accounts existed signs in as before and appears in the list as `owner`.

```bash
pctl users invite you@example.com --role admin       # prints a link that works once
pctl users                                           # accounts, their roles and how each one signs in
```

In Bridge: **Access > People > Invite someone**. The link opens a page where the person adds a passkey,
continues with single sign-on, or sets a password and scans a QR code into their authenticator app.

## Managing people

| What | Bridge (Access > People) | Command line |
|---|---|---|
| Invite | Invite someone | `pctl users invite EMAIL --role deploy [--days 7] [--name "Kim Lee"]` |
| Withdraw an invitation | Waiting for an answer > Withdraw | `pctl users revoke-invite ID` |
| Change a role | the person's menu > Make … | `pctl users role EMAIL admin` |
| Lost phone or key | the person's menu > Reset sign-in | `pctl users reset EMAIL` |
| Turn off for now | the person's menu > Turn off | `pctl users disable EMAIL` / `enable EMAIL` |
| Remove | the person's menu > Remove | `pctl users remove EMAIL` |
| Name and address | | `pctl users set EMAIL --name "Kim Lee" [--email new@example.com]` |
| Limit to some apps | the person's menu > Limit to some apps | `pctl users apps EMAIL shop=deploy blog=read` (no pairs: every app) |

- **Reset sign-in** clears every passkey, password, code and single sign-on link of the account, ends its
  sessions and gives a new link. The account keeps its role and its history.
- **Turning off or removing** an account ends its sessions at once. A lower role takes effect on the next
  request, because the role is read again for every request. A higher one takes effect with the next sign-in,
  because a session never becomes more than it was when it began; Bridge says so when somebody tries before that.
- **Guards:** you cannot lower, turn off or remove your own account, the last admin cannot be lowered or
  removed, and nobody can remove their last way to sign in.

### Limited to some apps

An account with the read or deploy role can be limited to a list of apps, each with its own role there, for
example a contractor who deploys `shop` and only looks at `blog`:

```
sudo pctl users apps kim@example.com shop=deploy blog=read
```

A limited account sees those apps and nothing else of the server: no other app's name, no Platform, Data,
Doctor, Recovery or Activity pages, no platform settings, no Ask, no AI-client grants. Its overview lists its
apps, and live traffic shows their rows only. On each listed app it can do what its role there allows
(roll back, approve, run a job, steer a canary), never more than the account's own role. Admins are never
limited: administering the server is server-wide, so lower the role first.

The broker enforces the limit on every request, after the role check (`pctl/appscope.py`). A route that is not
on its short list of app pages and app actions is refused for a limited account, so a new page stays closed
until it is placed on that list on purpose. Changing the limit ends the account's sessions; if the account
file cannot be read, the session is refused rather than let through unlimited.

For several people who work on the same apps, make an [organization](organizations.md): it has the apps, each person a role in it, and a manager who looks after its people without being an admin of the server.

Each person manages their own sign-in under **Access > Your account**: add or remove passkeys, change
the password, and sign out their other sessions. Removing a passkey or changing the password ends every other
session of the account.

## It is you, once more

A session is a key that whoever holds it can use until it ends. So before something that outlives the session,
Bridge asks for you: a dialog names what you are about to do, and your passkey signs it, or your authenticator app
gives its next code (the code you signed in with is used up; wait for the next one). It asks each time, for:

- adding a passkey, inviting someone, resetting someone's sign-in, setting up single sign-on;
- giving an account a higher role or more apps, or turning it on again; inviting to an [organization](organizations.md), and giving somebody in it or the organization itself more;
- making an MCP connection key, letting an MCP client in, and letting a [laptop](laptop.md) in;
- connecting or disconnecting a service (GitHub, Cloudflare and the others) and changing the platform's settings.

The passkey signs that one request with those fields: a page that shows one thing and sends another gets nowhere, and
the answer works once. Lowering, turning off, removing, declining and ending sessions never ask. **Not now** changes
nothing and leaves what you typed. Every answer is in Activity ("It was you: inviting someone"), and so is a wrong
one. Wrong ones count towards the limits of the sign-in.

An account that signs in with single sign-on alone has neither a passkey nor a code: for what makes a way in it needs a
sign-in less than 10 minutes old, and Bridge offers to sign in again on the same page. Give such an admin a passkey
too (**Access > Your account**).

## Single sign-on

Single sign-on uses the OpenID Connect authorization code flow with PKCE (S256), a state and a nonce bound to
one sign-in, and an ID token whose signature (RS256, ES256 or EdDSA) is checked against the provider's
published keys. The client secret stays in the account file on the server and is never shown again.

### Register Bridge with your provider

| Provider | Issuer URL | Where |
|---|---|---|
| Google Workspace | `https://accounts.google.com` | Google Cloud console > APIs & Services > Credentials > OAuth client ID, type Web application |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Entra admin center > App registrations > New registration, platform Web |
| Okta | `https://<org>.okta.com` | Admin console > Applications > Create App Integration > OIDC, Web Application |
| Keycloak | `https://<host>/realms/<realm>` | Realm > Clients > Create client, client authentication on |
| Authentik, Zitadel, others | the provider's issuer | an OpenID Connect web application with a client secret |

In every case:
- **Redirect URI:** `https://<web sign-in host>/sso/callback` (shown in Bridge and by `pctl users sso`).
- **Scopes:** `openid email profile`.
- **Entra ID:** use your tenant ID in the issuer (the multi-tenant `common` and `organizations` addresses are
  refused), and add the optional ID token claims `email` and `xms_edov` (Token configuration > Add optional
  claim). Entra does not send `email_verified`; `xms_edov` is how it says the address's domain is verified.

### Turn it on

In Bridge: **Access > Single sign-on > Set up**. Or on the server:

```bash
pctl users sso set --issuer https://accounts.google.com --client-id 1234.apps.googleusercontent.com \
    --domain example.com --join-role read          # asks for the client secret without echoing it
pctl users sso                                      # what is configured, and the redirect URI
pctl users sso off
```

`--secret-file FILE` reads the secret from a file instead, and `--no-secret` registers a public client.
Bridge checks the provider's discovery document before saving: it must use HTTPS, name the same issuer,
offer the authorization code flow, and sign ID tokens with an algorithm Bridge accepts. PKCE is sent to
every provider, also to one that does not advertise it.

### Who gets in

A single sign-on identity opens an account in exactly one of these ways, checked in this order:

1. **It is already linked.** The provider's issuer and subject (`iss`, `sub`) were linked to the account
   before. The address is not used again, so a renamed address keeps its account.
2. **The person followed an invitation.** The provider confirms the invited address, and the new account is
   linked to that identity.
3. **An existing account at one of your domains.** The account is linked on its first single sign-on.
4. **Anyone at your domains,** when you set `--join-role`: people with a verified address at a listed
   domain join with that role, no invitation needed.

Everyone else is refused and told to ask an admin. An address only counts when the provider vouches for it:
`email_verified` (or `xms_edov` for Entra ID), and for Google the account must belong to your Workspace
domain (the `hd` claim). A personal Google account created with a work address has no `hd` and keeps
working after its owner leaves, so it never joins by domain and never takes over an account.
`--allow-unverified-email` trusts addresses the provider does not mark verified, for invitations only: such an
address can open the invitation sent to it, but never links an existing account or joins by domain (cases 3
and 4 need the provider's own `email_verified` or `xms_edov`). Use it only for a directory you run yourself.

An account that already signs in with a passkey or a password is not linked by address alone outside your
domains. To move such a person to single sign-on, reset their sign-in and let them choose single sign-on on
the new link.

## Security

- **Storage.** Accounts, invitations and the single sign-on settings are in `/etc/paas/keys/users/users.json`
  (root, 0600, written atomically under a lock), sealed with the other keys by host checkpoints. Passwords
  are stored as scrypt (N=2^15, r=8, p=1), invitation links only as SHA-256 hashes, passkeys as public keys.
- **Passkeys.** The relying party is the web sign-in host, the origin must be `https://<host>`, user
  verification is required and attestation is not requested. Every challenge is random, works once, for
  one purpose, for five minutes. A signature counter that goes backwards is refused, which catches a cloned
  authenticator that keeps a counter.
- **Passwords and codes.** At least 12 characters, a code from an authenticator app (RFC 6238) that is
  accepted once per account, and an answer that never says which part was wrong or whether the account
  exists.
- **Limits.** For every kind of sign-in (passkey, single sign-on, password, invitation) an address is blocked
  for an hour after 5 failures in 15 minutes; an IPv6 network of one line (/64) is one address. After 20 wrong passwords
  or codes in an hour from anywhere, signing in with a password closes for an hour. That keeps out who guesses, not you:
  passkeys, single sign-on and invitations cannot be guessed and stay open, and a password still works from an
  address somebody signed in from in the last 30 days. The owner is told; `pctl access web unlock` reopens it. SSH and
  WireGuard are never affected. A single sign-on provider that does not answer is nobody's failed sign-in: the page says so after
  at most 20 seconds, and passkeys and passwords work meanwhile.
- **Sessions.** A session belongs to one account and one role, lasts an hour for admin (4 hours deploy,
  12 hours read) and is checked against the account on every request. Access > Sessions shows who holds each
  session and ends any of them; anyone ends their own other sessions under Your account, and removing a
  passkey or changing a password does it too (R11-38). What outlives a session, or changes what the server is
  connected to, asks the person again ([It is you, once more](#it-is-you-once-more); R11-39, R11-40).
  Sessions through WireGuard or Cloudflare Access prove that identity at every request, and SSH sessions
  are the server's own, so the rule is for web sign-in sessions. A stolen session can still do for its hour
  what its role does and what can be undone: deploy, roll back, change an app.
- **Audit.** Every change is an event: `user.invited`, `user.joined`, `user.reset`, `user.changed`,
  `user.removed`, `user.invite_revoked`, `user.passkey_added`, `user.passkey_removed`,
  `user.password_changed`, `access.sso.on`, `access.sso.off`, and every sign-in (`console.session`, with the
  account and how it signed in) or refusal (`console.signin_failed`), and every time a person was asked again
  (`console.confirmed`, `console.confirm_failed`, with what for).
- **Standard library only.** WebAuthn, the ES256, RS256 and Ed25519 signature checks, the CBOR and COSE
  parsing and the QR code are implemented in Python's standard library, with no third-party package on the
  sign-in path. The test suite checks them against OpenSSL and a software authenticator.

What it does not protect against:
- a phished password *and* a phished live code: passkeys and single sign-on with phishing-resistant
  factors do;
- a compromise of your identity provider, which can sign anyone in through single sign-on;
- someone who holds the invitation link before the invited person opens it: send links over a channel you
  trust, and keep them short-lived.
