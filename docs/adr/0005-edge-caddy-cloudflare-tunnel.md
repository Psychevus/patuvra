# ADR-0005: Edge = Cloudflare Tunnel -> Caddy (admin API on a unix socket)

Status: accepted (Caddy verified in PoC; Tunnel pending credentials) - 2026-12-01

* Tunnel: no inbound 80/443, origin IP not needed for traffic, TLS/WAF/cache/Access at the
  edge, and DR is "start cloudflared with the same credentials elsewhere" - no DNS change.
  One wildcard ingress rule (`*.domain -> caddy`) means adding an app needs no Cloudflare change.
  Preview hosts are first-level (`pr-7--app.domain`) because Universal SSL covers only one level.
* Caddy instead of Traefik: pctl renders the complete config deterministically and loads it
  atomically (`POST /load` rolls back on error); no Docker socket is mounted into the router.
  Caddy >= 2.11.9 required (many 2026 advisories). `stream_close_delay` keeps WebSockets alive
  across reloads caused by other apps' deploys.
* `ops.*` is served only to the edge network (remote_ip), because app containers share a
  network with Caddy and could otherwise bypass Cloudflare Access (verified: T09/T21).
Fallback when the tunnel is down: documented direct mode (needs approval: firewall + DNS).
