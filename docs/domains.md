# Domains and the edge (0.5)

Platform domain: **example.org** (registered 2026-12-02). Code: `pctl/domains.py`, `pctl/access.py`,
`host/systemd/paas-tunnel.service`; UI: Bridge > Integrations > Platform domain.

## Layout
| Host | Goes to | Login | Notes |
|---|---|---|---|
| `bridge.example.org` | console, 127.0.0.1:7070 | Cloudflare Access, verified again at the origin, plus the console session | admin; never routed through the wildcard |
| `status.example.org` | Caddy (static status) | Access until you approve publication | |
| `docs.example.org` | Caddy (static docs) | Access until you approve publication | |
| `example.org` | Caddy (site) | Access until you approve publication | publishing is an owner decision |
| `*.example.org` | Caddy: apps and previews | the app decides | unknown names get 404 from Caddy |
| `api.example.org` | reserved, not routed | | added when an API needs it |

No origin port is opened: `cloudflared` runs as a pinned, non-root, read-only container on the host
network and only connects outwards. Only SSH stays public. Direct loopback access to Bridge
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
* **plan** (read-only): checks that the zone ID belongs to exactly this domain, its status (active vs
  pending nameserver change, with the nameservers to set), existing records (collisions: records
  Patuvra did not create are listed and never touched), tunnel and Access apps to create or keep, cost.
* **apply** (admin, typed confirmation): tunnel (remote-managed), token to `/etc/paas/keys/tunnel.token`
  (0400, never returned), Access policy + one self-hosted app per protected host, tunnel ingress with
  Access required on protected hosts and a 404 catch-all, proxied CNAMEs tagged "managed by patuvra",
  console public-host configuration (team, audience, admin emails), then starts `paas-tunnel`.
  Idempotent: a second apply changes nothing.
* **verify** (from the outside): every name resolves to Cloudflare, TLS is valid, protected hosts
  redirect to the Access login, a random app name reaches Caddy and gets 404. Readiness counts the
  edge only after a passing verify.

## Provider neutrality
The engine is plan/apply/verify over a layout; Cloudflare is the first adapter. A provider-neutral
alternative for future installations: A/AAAA records to the server, Caddy terminating TLS (ACME),
console still loopback-only behind an SSH tunnel or a VPN. Not built yet; nothing in the platform
requires Cloudflare to deploy apps.

## What the owner does (once)
1. Cloudflare dashboard: add `example.org` (Free plan), then at the registrar (GMO / Onamae.com)
   replace the nameservers `01-04.dnsv.jp` with the two Cloudflare nameservers shown.
2. Zero Trust: create the organisation (team name, Free plan). Note the team domain
   `<team>.cloudflareaccess.com`.
3. Create an account API token (Bridge > Integrations > Cloudflare > Connect shows the template link):
   Zone DNS Edit limited to example.org, Account Access: Apps and Policies Edit, Cloudflare One
   Connector: cloudflared Edit. Paste it with the account ID, zone ID and team domain.
4. Bridge > Integrations > Platform domain: Plan, read it, Apply, Verify.
