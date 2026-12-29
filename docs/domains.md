# Domains and the edge

The platform's own domain, here **example.org**. Code: `pctl/domains.py`, `pctl/doors.py`, `pctl/access.py`,
`host/systemd/paas-tunnel.service`; UI: Bridge > Integrations > Platform domain; on the server `pctl domain`.

## Layout
| Host | Goes to | Login | Notes |
|---|---|---|---|
| `bridge.example.org` | console, `/run/paas-console-public/http.sock` | Cloudflare Access, verified again at the origin, plus the console session | admin; never routed through the wildcard |
| `status.example.org` | Caddy (static status) | Access until you approve publication | |
| `docs.example.org` | Caddy (static docs) | Access until you approve publication | |
| `example.org` | Caddy (site) | Access until you approve publication | publishing is an owner decision |
| `*.example.org` | Caddy: apps and previews | the app decides | unknown names get 404 from Caddy |
| `api.example.org` | reserved, not routed | | added when an API needs it |

A name has one owner: an environment (`hosts` in `paas.toml`), a Supabase plane's public name, or Bridge itself (its own
names, the web sign-in, the remote MCP address). Whoever asks for a name that another one has is told whose it is before
anything is committed, and `pctl validate APP` says it too.

To move a name to another app, change both files in one commit. The app that has it answers on it until the new one is live,
and `pctl status` says so meanwhile. When two apps swap their names, the first of them is deployed and answers on both names
until the second one is live, also when that one waits for your approval, goes through a canary or does not come up.

The names belong to the environment, as Git says, and not to a release. After a rollback the older release goes on answering on
the names that came since, and leaves a name that it had before with its new owner. An app or environment that Git no longer
asks for, or whose file cannot be read, keeps its names until you destroy it or correct the file.

No origin port is opened: `cloudflared` runs as a service of the host with a user of its own and no capabilities, from
the digest-pinned image, and only connects outwards. Only SSH stays public. Direct loopback access to Bridge
(`ssh -L 17070:127.0.0.1:7070`) remains the recovery path and is never affected by the domain.

## Defence in depth for Bridge
1. Cloudflare Access policy (your emails, one-time PIN), enforced at Cloudflare's edge.
2. The tunnel ingress for `bridge.` requires an Access token too (`originRequest.access`).
3. The console verifies the `Cf-Access-Jwt-Assertion` itself (RS256 against the team's published
   certificates, issuer, audience tag, expiry) and refuses ANY request that carries Cloudflare headers
   without it, whatever its Host header says. Fails closed when certificates cannot be fetched.
4. Origin allow-list: only emails listed for a role get a session (admin for the emails given at
   apply time); tokens minted this way are bound to that email.
5. The console's own bearer tokens, roles, CSRF/Origin checks and CSP still apply.

## Provisioning: plan -> apply -> verify

```
sudo pctl domain plan example.org --email you@example.com
sudo pctl domain apply example.org --email you@example.com
sudo pctl domain verify
sudo pctl domain status
```

* **plan** (read-only): checks that the zone ID belongs to exactly this domain, its status (active vs
  pending nameserver change, with the nameservers to set), existing records (collisions: records
  Patuvra did not create are listed and never touched, and neither is the address of private access), tunnel and Access
  apps to create or keep, what others added to the tunnel (`kept`), and who can no longer log in after it
  (`loses_sign_in`).
* **apply** (admin, typed confirmation in Bridge): tunnel (remote-managed), token to `/etc/paas/keys/tunnel/token`
  (0400, never returned), Access policy + one self-hosted app per protected host, tunnel ingress with
  Access required on protected hosts and a 404 catch-all, proxied CNAMEs with the comment "managed by paas instance ID",
  console public-host configuration (team, audience, admin emails), then starts `paas-tunnel` and says whether it
  connected. A second apply changes nothing and leaves the connector's connections alone; one that was cut off half-way is
  finished by the same command. `--email` names everybody who may log in, so give all of them each time.
* What somebody else added to the tunnel stays: the remote MCP address ([mcp.md](mcp.md)), an upload address, a hostname
  from the Cloudflare dashboard. Their rules go before the wildcard. When the platform moves to another domain, the names of
  the former one leave the tunnel; their records and Access apps stay in Cloudflare until you delete them.
* **verify** (from the outside): every name resolves to Cloudflare, TLS is valid, protected hosts
  redirect to the Access login, a random app name reaches Caddy and gets 404. Readiness counts the
  edge only after a passing verify.

## When the tunnel carries nothing

The watchdog looks at the connector once a minute, whether Docker answers or not, and asks it how many connections to
Cloudflare it has. After three looks in a row in which it does not stay up or has none, the owner is told ("The public
addresses of this server are down"), again every six hours, and once it is back. `pctl doctor` has it as a critical finding
with what the connector says itself. The same goes for direct HTTPS (`pctl ingress`).

| It says | Do |
|---|---|
| `Provided Tunnel token is not valid`, `Unauthorized` | `sudo pctl domain apply` fetches the token again |
| `no such host` | this server cannot resolve names: `pctl net --probe` |
| `Failed to dial a quic connection` | port 7844 outwards (UDP, or TCP for http2) is closed to it |

To go without the tunnel: `systemctl disable --now paas-tunnel`. One that is switched off is not watched.

## Without Cloudflare
Nothing in Patuvra needs Cloudflare. `sudo pctl ingress --apply` answers on this server's own ports 80 and 443 instead and
gets the certificates itself: point each name's DNS at the server ([network.md](network.md)). Bridge then stays reachable
over SSH or WireGuard, or gets a web sign-in of its own ([access.md](access.md)). The two ways exclude each other for one name,
not for the server.

## What the owner does (once)
1. Cloudflare dashboard: add `example.org` (Free plan), then at the registrar replace its nameservers with the two
   Cloudflare nameservers shown.
2. Zero Trust: create the organisation (team name, Free plan). Note the team domain
   `<team>.cloudflareaccess.com`.
3. Create an account API token (Bridge > Integrations > Cloudflare > Connect shows the template link):
   Zone DNS Edit limited to example.org, Account Access: Apps and Policies Edit, Cloudflare One
   Connector: cloudflared Edit. Paste it with the account ID, zone ID and team domain.
4. Bridge > Integrations > Platform domain: Plan, read it, Apply, Verify.
