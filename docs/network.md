# Network: dual-stack design and per-family intelligence

## Principles
* Public traffic reaches apps only through the outbound Cloudflare tunnel. The origin publishes no web
  port on any address family and no public name (A or AAAA) points at it.
* IPv4-only installations are fully supported. Nothing in the platform requires IPv6; IPv6 is an extra
  path, measured and guarded like the first one.
* Every family gets the same firewall policy (parity is checked, not assumed).
* Network changes on a remote machine are applied with an independent rollback owned by PID 1
  (`host/net-safe-apply.sh`), never by a bare `netplan apply` over SSH.

## Typical provider setup this handles: a /128 with an off-prefix gateway
Many VPS providers give a VM one IPv6 address (/128) whose gateway is outside any prefix the VM owns.
Configuring it as a /64 is a common mistake: the kernel then treats the whole /64 as on-link and sends
traffic for neighbours in that range by neighbour discovery instead of through the router. The
correct netplan form is the /128, a link-scope host route to the gateway, and an on-link default:

```yaml
      addresses:
        - 2001:db8:c:218::173e/128
      routes:
        - to: 2001:db8:c:2ff:ff:ff:ff:ff/128
          scope: link
        - on-link: true
          to: ::/0
          via: 2001:db8:c:2ff:ff:ff:ff:ff
```

Apply it with `host/net-safe-apply.sh NEW.yaml --target /etc/netplan/FILE.yaml` (first with `--check`):
1. `netplan generate` into a scratch root; the interface is read from the generated units, never
   assumed;
2. a checkpoint and copies of the old and new files (/var/lib/paas-net-changes/STAMP, root's only; /var/lib/paas/net-changes up to 0.21.0);
3. an independent rollback: a transient systemd timer owned by PID 1 (default 300 s) restores the old
   file and re-applies it unless disarmed, so a dropped SSH session cannot strand the machine;
4. `netplan apply` in a transient unit;
5. checks for every family the file configures (address, default route, gateway, source address,
   outbound HTTPS), DNS and sshd; any failure rolls back at once; success disarms the timer.

Manual rollback (from the provider's console if SSH is gone):
`install -m 600 /var/lib/paas-net-changes/STAMP/before.yaml /etc/netplan/FILE.yaml && netplan apply`

## Assessing exposure per family
`pctl net` derives exposure from facts: every listening socket x the global addresses of its family x
the firewall rules that apply to that family. A service is "exposed" only when all three allow it.
Recommended posture, which the platform's own services follow:
* only sshd listens publicly; the front door, console, registry and backup endpoints listen on
  loopback or unix sockets; databases and caches sit on internal Docker networks without published
  ports;
* containers get no IPv6 (Docker's `ipv6` stays off); a `docker_ipv6` finding appears otherwise;
* the same firewall policy on both families (`firewall_parity` finding otherwise; `ipv6_unfiltered`
  is critical when IPv6 is up but ufw does not filter it);
* no public A/AAAA record for the origin and no PTR pointing at an owned domain;
* confirm with a scan from another network: listeners and rules on the host are evidence, not proof.

## Which services need which family
`pctl net --probe` resolves the platform's external dependencies per family:

| Needs | IPv4 | IPv6 |
|---|---|---|
| github.com (GitOps, deploy keys) | yes | **no AAAA** |
| ghcr.io (images) | yes | **no AAAA** |
| registry-1.docker.io, r2.cloudflarestorage.com, api.cloudflare.com, archive.ubuntu.com, console.neon.tech | yes | yes |
| aws-0-eu-central-1.pooler.supabase.com | yes | **no AAAA** |

IPv4 therefore remains required on this platform; an IPv6-only machine could not pull from GitHub or
GHCR without a NAT64/DNS64 path. Doctor reports this instead of discovering it during a deploy.

## What the platform does (pctl/netintel.py)
* **Snapshot** (metrics timer, every 10 min, local only): addresses, uplink, default route and
  gateway per family, host-route detection, on-link prefixes, MTU, firewall state and parity,
  exposure, resolvers, Docker IPv6. Cached in /var/lib/paas/network.json because the sandboxed
  console cannot read the firewall.
* **Probes** (hourly, or at once when the addressing changes; `pctl net --probe` on demand): gateway
  ping, source address, DNS per resolver, outbound HTTPS, full-size DF packets, dependency families.
* **Findings** (doctor and Bridge): `ipv6_unfiltered` (critical), `firewall_parity`,
  `exposed_listener`, `no_default_route`, `gateway_unreachable`, `docker_ipv6`, `egress_broken`,
  `dns_unreachable`, `pmtu`, `source_address`.
  `no_default_route` is medium for IPv6 on a server that has IPv4: a program that asks for an IPv6 address is refused at once and
  uses IPv4. It is high when this server takes visitors itself (`pctl ingress`), or when IPv4 is what has no route. It says whether
  the interface's configuration asks for one, which gateway it was by before (or which single address has a route by itself, as a
  gateway outside of the prefix does), and the command that puts it back. What makes
  programs wait is a gateway that does not answer (3 s for each address) or one behind which packets get lost (until their own timeout):
  `gateway_unreachable` and `egress_broken`.
* **Events**: `network.changed` (addresses, prefixes, gateways or uplink differ from the last snapshot,
  e.g. a provider edited the configuration while the machine was off), `network.degraded`,
  `network.recovered`.
* **Watch**: a monitored name that resolves to both families is checked over each; "works over IPv4
  but not over IPv6" is reported as its own problem (visitors whose network prefers IPv6 cannot reach
  it).
* **Bridge > Platform > Network**: one lane per family (address, gateway, firewall, exposure,
  outbound), the dependency table, and what the platform noticed.

On an IPv4-only machine the IPv6 lane says "not configured" and nothing is reported as a problem.

## Direct HTTPS (without a Cloudflare Tunnel)
By default web traffic reaches the server through a Cloudflare Tunnel and ports 80 and 443 stay closed.
A server without Cloudflare can terminate TLS itself instead:

```bash
sudo pctl ingress                                   # the plan and what it means; changes nothing
sudo pctl ingress --apply --email you@example.com   # switch it on (the address is optional)
sudo pctl ingress --check                           # order and verify the certificate of every routed name
sudo pctl ingress --apply --console                 # also publish Bridge at the web sign-in host (see below)
sudo pctl ingress --off                             # stop the listener and close both ports again
```
Before `--check`, point each name's A (and AAAA) record at the server.

### How it is built (pctl/ingress.py)
```
visitor --TLS--> paas-ingress.service (80, 443) --> front door 127.0.0.1:8080 --> proxy --> app
```
* **A host service, not a container.** `paas-ingress.service` runs the proxy's own binary, extracted from the
  digest-pinned image the edge container uses and verified before every start. Like the tunnel connector it does
  not depend on dockerd, so public connections survive a Docker restart. It runs as a throw-away user whose only
  privilege is binding ports below 1024, and it reaches apps only through the front door.
* **Nothing else changes.** Routing, release switches, previews, health gates and probes are the front door's, as
  with the tunnel. Both paths can run side by side, which makes a move from one to the other a DNS change.
* **Certificates on demand, for routed names only.** The ingress has a static configuration and names no app.
  At the first handshake for a name it asks the front door (`/__paas/tls-ask`) whether that exact name is routed,
  and orders a certificate only then (Let's Encrypt by default; `acme_ca` selects another ACME directory, or
  `"internal"` for the proxy's own CA on a private network). A new app therefore needs no reload, and a visitor
  cannot make the server order certificates for invented names. Renewal is automatic.
* **Nothing the visitor sends is trusted.** The visitor's address is the TCP peer: `X-Forwarded-For`,
  `X-Forwarded-Proto` and `X-Real-Ip` are set from the connection, and headers that a CDN would vouch for
  (`Cf-*`, `True-Client-Ip`, `Forwarded`) are removed.
* **Plain HTTP only redirects** to HTTPS. HTTP/3 is off, so no UDP port is opened.

### How many clients at once

The front door serves 2,000 connections at a time, and direct HTTPS lets about 5,000 clients in and serves as many of them.
Above that a new client is turned away or waits; those inside go on. Each number fits the memory of the part that holds it
(`edge/compose.yaml`, `paas-edge-relay.service`, `paas-ingress.service`), and the release gate holds each of them at 2,500
clients, also ones that do not read what they asked for or that send what the app does not take. A Supabase plane's gateway
takes 400, and its own HTTPS end, which apps on the server use, about 140 at a time. There is no limit for one address: a
single machine can take all of these places.
Behind the tunnel that is Cloudflare's to stop; with direct HTTPS it is yours (a filter in front, or your provider's).

What waits in a connection is memory of the program that holds it, and Linux counts it against the program's limit. The
platform's own parts keep it small: 64 to 256 KB for each client. With direct HTTPS that takes one setting of the server,
`net.ipv4.tcp_notsent_lowat`, which the ingress sets to 64 KB at its start unless you have set it. Every service of an app
starts with that bound at 128 KB: without it a file of some megabytes, sent to a few hundred slow clients at once, waited in
the app's memory with up to 1 MB for each of them. What the app itself reads into its memory before it sends it is still the
app's.

### What you trade
| | Tunnel | Direct HTTPS |
|---|---|---|
| Open ports | 22 | 22, 80, 443 |
| Server address | hidden behind Cloudflare | public (DNS points at it) |
| DDoS filter, WAF, CDN cache | Cloudflare's | none: bring your own if you need one |
| TLS keys | at Cloudflare | on this server (`/var/lib/paas-ingress`, readable by the service only) |
| Third party in the request path | Cloudflare | none |
| Bridge from a browser | Cloudflare Access, or web sign-in | web sign-in only (password and one-time code), on request |
| Wildcard routes (`*.example.com`) | served | not served: a certificate is ordered per exact name |

`pctl audit` treats 80 and 443 as open on purpose while `direct_https = true`, and reports them like any other
exposed socket when it is not. Readiness shows the item as "reachable over HTTPS (ports 80 and 443 open on purpose)".

### Limits
* Bridge is published this way only when you ask for it: set up web sign-in (`sudo pctl access web host --host
  bridge.example.com`, `sudo pctl access web setup`: a password and a one-time code), then `sudo pctl ingress
  --apply --console`. Only that one host name reaches the console, through the console's own internet-facing
  listener, and the ingress gets the group that may open that socket only while Bridge is published
  (`--no-console` takes both away). Without it, reach Bridge over SSH (`ssh -L 7070:127.0.0.1:7070`) or WireGuard
  (docs/access.md).
* Image delivery from CI (`templates/github`) is published only when you ask for it: `sudo pctl ingress --apply
  --intake --intake-host deploy.example.com`. Only the `/_paas/` path of that one name reaches the intake's
  socket; every other path of it goes to the front door like any name, and Bridge does not have to be published.
  The intake accepts nothing without a GitHub identity token for a connected repository (docs/autodeploy.md).
  `--no-intake` takes it away again. Servers that build from the repository themselves need none of this.
* When Bridge listens for WireGuard devices on port 443 of the WireGuard interface, the ingress cannot claim
  every address: set `direct_https_bind = ["<public address>", ...]` in platform.toml and apply again.
* Certificate authorities limit orders per domain (Let's Encrypt: 50 certificates per registered domain per
  week). Many short-lived preview names under one domain can reach that limit; previews are better served
  through the tunnel or under a wildcard certificate from elsewhere.
* Behind NAT (a cloud "floating" address) `--check` cannot tell whether DNS points here; it says so and still
  verifies the certificate.
