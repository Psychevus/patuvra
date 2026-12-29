# Private access to Bridge

Bridge, the web console, is an administrative interface. By default it is not reachable from the public
internet, and it must not depend on a provider that needs payment details just to sign up. Access is
modular: SSH forwarding always works, WireGuard is the default for everyday use, Cloudflare Access remains
an optional provider, and **web sign-in** (password + authenticator code, through the tunnel) is an
opt-in for owners whose devices cannot run WireGuard ([Web sign-in](#web-sign-in-opt-in-public)).

```
phone / laptop ── WireGuard (UDP 51820, one key per device) ──▶ paas-wg 10.147.83.1
                    split tunnel: only 10.147.83.1/32                  │
                                                                       ▼
                       https://bridge.example.org ──▶ 10.147.83.1:443 (bound to paas-wg only)
                       (DNS-only A record → private address)            │ TLS (Let's Encrypt, DNS-01)
                                                                       ▼
                                                    unprivileged front ──▶ broker (own user)
                                                    peer address → device → role (live)
emergency: ssh -L 17070:127.0.0.1:7070 host, then `pctl console` (always available, unchanged)
```

## Choosing the transport

| Option | Needs payment details | Third party in the path | Existing VPN apps | Windows / Android | Verdict |
|---|---|---|---|---|---|
| **Native WireGuard** (chosen) | no | none | works next to them on Windows; on Android see below | official apps | small, kernel-native, silent to anyone without a key |
| SSH forwarding | no | none | unaffected | built into Windows; Termux etc. on Android | kept as the emergency path; impractical on a phone |
| Tailscale | free tier needs an account (Google, GitHub, Microsoft...) | coordination server, DERP relays | its own VPN slot | good apps | convenient, but an outside service controls who joins |
| Headscale | no | none (self-hosted control server) | Tailscale apps | Android app supports custom servers | a whole control plane to run and patch for one host |
| Cloudflare Access | Zero Trust onboarding asks for a card | Cloudflare | browser only | any browser | still available as a provider; not the default |
| Web sign-in (opt-in) | no | Cloudflare (tunnel, TLS) | unaffected: a browser page | any browser | public sign-in page, two factors; for phones whose VPN slot is taken |

Native WireGuard wins on every criterion that matters here:
- no account and no payment;
- no third party between the device and the host;
- a few kernel lines instead of a service;
- nothing answers on the port without a registered key, so port scans see nothing.

## Design

- **Interface `paas-wg`:**
  - addresses 10.147.83.0/24, host 10.147.83.1, UDP 51820, over IPv4 and IPv6;
  - a oneshot `paas-wg.service` (wg-quick);
  - the private key stays in `/etc/paas/keys/wg/` (mode 0600; ignored by etckeeper; never in backups).
- **One key per device:**
  - preferably generated on the device; the server then sees only the public key;
  - each device gets its own `/32`, and the server accepts packets from that address only
    (AllowedIPs);
  - the device's config routes only `10.147.83.1/32` into the tunnel (split tunnel). Its other
    traffic, DNS and any other VPN are untouched.
- **No forwarding:**
  - the nftables table `inet paas_wg` drops every forwarded packet from or to `paas-wg`;
  - it runs at priority -10, ahead of Docker's rules;
  - a device reaches the host's Bridge listener and nothing else: no containers, no other networks,
    not the internet.
- **Listener bound to the interface:**
  - `paas-console-wg.socket` listens on `10.147.83.1:443` with `BindToDevice=paas-wg`;
  - the same address reached any other way gets no connection;
  - socket activation hands the connection to the unprivileged front, as with the other listeners.
- **TLS with a real certificate:**
  - Let's Encrypt via DNS-01, so the host needs no open HTTP port;
  - the challenge records are written by `pctl access acme-auth` through a Cloudflare token limited
    to DNS on that one zone (it also creates the A record);
  - `certbot.timer` renews; the deploy hook installs the certificate through systemd credentials,
    so the front never reads `/etc/paas`.
- **Name:**
  - `bridge.<domain>` is a DNS-only (never proxied) A record pointing at the private address
    10.147.83.1;
  - the name resolves everywhere, but only a device inside the tunnel can connect;
  - no AAAA record, and the origin is not exposed.

## Authentication and origin trust, redesigned for the tunnel

- **The tunnel is the authentication:**
  - the front passes the peer address to the broker, which maps it to the registered device;
  - an address no device owns gets 403;
  - WireGuard has already proven the key, and AllowedIPs pins the address to that key.
- **Sessions:**
  - `POST /api/session/access` gives a registered device a session token bound to that device;
  - the token's role is capped live at the device's current role;
  - a downgrade takes effect on the next request, a removal at once, and removal also revokes the
    device's sessions;
  - a token copied to another device is refused.
- **Separate origins:**
  - `Host` must be the configured Bridge name on the WireGuard listener;
  - loopback tokens (from `pctl console` over SSH) are refused through the tunnel, and
    device-bound tokens on loopback;
  - CSRF and JSON checks are unchanged.

## Using it

### Add a device (key generated on the device: recommended)
The device's private key is generated on the device and never leaves it. Only its **public** key
travels, and it is safe to send by any channel, including chat.

- **Windows (role admin):**
  1. Install WireGuard from wireguard.com/install (it needs an administrator account to install and to
     manage tunnels).
  2. Open WireGuard ▸ the arrow next to "Add Tunnel" ▸ **Add empty tunnel…**. Name it `bridge`.
  3. Copy the line `Public key: …` shown at the top. Do not change or copy the `PrivateKey` line.
  4. Leave the dialog open (or Save and reopen it with Edit later).
- **Android (role read):**
  1. Install WireGuard (Play Store or F-Droid).
  2. Tap **＋** ▸ **Create from scratch**. Name it `bridge`.
  3. Tap the generate icon next to Private key; the public key appears below it. Long-press to copy
     the **public key** only.
- **Send the public key and the role**, or run it yourself on the server:
  ```bash
  pctl access add laptop --pubkey <public key> --role admin
  pctl access add phone  --pubkey <public key> --role read
  ```
  It prints `Address` and a `[Peer]` section (server public key, `AllowedIPs = 10.147.83.1/32`,
  endpoint, keepalive). On Windows, paste them below the tunnel's own `PrivateKey` line and Save.
  On Android, enter the Address under Interface, then **Add peer** with the printed values.
- **Activate the tunnel and open `https://bridge.<domain>/`.** The page opens a session for the device
  by itself, with the device's role: no password, no token in the URL.

Registration needs an administrator on the server (SSH, or an admin Bridge session). That is the
owner's explicit approval of each device: no device can enroll itself.

Without a device-generated key, `pctl access add phone --role read` writes a complete config to
`/root/paas-access/phone.conf` (mode 0600). Import it, then delete the file. This is less private: the
server saw the device's private key.

### Switch it on, change it, switch it off
```bash
pctl access enable --host bridge.<domain>       # says which address and port devices connect to
pctl access enable --endpoint-v4 198.51.100.7   # behind NAT: the address your router has, with UDP 51820 forwarded
pctl access enable --port 51821                 # another port: the firewall rule moves with it
pctl access disable                             # interface, listener and firewall rules go; the devices stay registered
```
If WireGuard does not start (a kernel without it, a port that another program holds), `enable` fails with the reason and
leaves nothing open; a change that does not work leaves the settings that did. After another address or port, change
the `Endpoint` line on every device. While it is off, `pctl access remove` still removes a device, and nothing
switches it on again but `pctl access enable`.

### Optional: a preshared key (post-quantum layer)
WireGuard's key exchange (Curve25519) is classical. A per-device preshared key mixes a 256-bit
symmetric secret into every handshake, so recorded traffic stays confidential even if Curve25519
falls to a future quantum computer ([crypto.md](crypto.md)). It is optional and per device:

```bash
pctl access psk laptop              # new key, live at once; the device cannot connect until it has it
cat /root/paas-access/laptop.psk    # in YOUR terminal over SSH (its key exchange is post-quantum hybrid)
```
Add the printed `PresharedKey = …` line to the `[Peer]` section of the device's tunnel (Windows: Edit;
Android: edit the peer), then `shred -u /root/paas-access/laptop.psk`. The key is never printed to
stdout, logged, or shown in Bridge. Running it again replaces the key.

### Remove or change
- `pctl access remove laptop` removes the device and its preshared key, and revokes its sessions at
  once. Other devices stay connected (`wg syncconf`, no interface restart).
- `pctl access status` lists devices, last handshakes, preshared keys (date only), the certificate
  expiry, and the providers.

### Living with other VPNs
- **Windows with OpenVPN (or another VPN client):** they coexist. Only 10.147.83.1/32 goes into this
  tunnel. WireGuard for Windows adds its blocking firewall rules ("kill switch") only when a tunnel
  has a single peer whose AllowedIPs contain a `/0` route (wireguard-windows `docs/netquirk.md`), so
  this tunnel never blocks the other VPN. A /32 route is more specific than any route OpenVPN pushes,
  including `10.0.0.0/8`. If OpenVPN carries all traffic (`redirect-gateway`), WireGuard's UDP packets
  to the server travel inside it, which works but adds overhead: if Bridge pages stall, uncomment
  `MTU = 1280` in the tunnel. A client whose own kill switch blocks non-VPN traffic may need an
  exception for UDP to the server's port 51820.
- **Android:** only **one VPN is active per user or profile**. Starting another VPN app stops the
  active one (Android developer documentation, VpnService). WireGuard and OpenVPN therefore cannot run
  side by side in the same profile. If OpenVPN is set as **Always-on VPN** with "Block connections
  without VPN", Android does not let another VPN start until you turn that off. Options, simplest first:
  - **Switch when needed:** turn on the `bridge` tunnel while you look at Bridge, then turn your usual
    VPN back on. For a read-only device this is usually enough.
  - **Work profile:** each profile has its own VPN slot, so a WireGuard app in a work profile runs
    beside OpenVPN in the personal profile. This needs a work profile you already have (for example from
    an employer's device management). Creating one just for this is not recommended.
  - **Private space (Android 15+):** it is a separate profile, but Google's help says apps in private
    space bypass the device's VPN, and it does not document a VPN app inside private space. Test it on
    the device before relying on it.
  - **One client that carries both:** some clients (sing-box based ones such as Hiddify, NekoBox, or
    v2rayNG) can add this WireGuard peer as an outbound routed only for 10.147.83.1/32, beside their
    usual traffic.
- **DNS:** a few resolvers and routers drop public answers that point at private addresses (DNS
  rebinding protection). If `bridge.<domain>` does not resolve, add `10.147.83.1 bridge.<domain>` to
  the hosts file (Windows: `C:\Windows\System32\drivers\etc\hosts`). On Android, use Private DNS with
  a resolver that does not filter, such as `one.one.one.one` or `dns.google`.

### Emergency
SSH stays the recovery path, independent of WireGuard, TLS and DNS:
```bash
ssh -L 17070:127.0.0.1:7070 root@<host>      # any free local port; 7070 is reserved on some Windows builds
pctl console --role admin --local-port 17070  # on the server: prints a one-time link for that port
```
A guide for hardened servers usually says `AllowTcpForwarding no`. SSH then refuses the first line ("administratively prohibited"), and the
installer says so. Allow it for the account you come with, in a file of its own such as `/etc/ssh/sshd_config.d/50-console.conf`, and
`systemctl reload ssh`:
```
Match User root
    AllowTcpForwarding local
```
If WireGuard itself breaks, `pctl access disable` removes the interface, its listener and its
firewall rules. Nothing else depends on it.

## Web sign-in (opt-in, public)
For an owner whose phone already runs another VPN (Android and iOS allow one at a time), and for a team, Bridge
can be signed in to on one public host name. It is off until the owner turns it on, and the other providers do
not change. Each person has an account with a passkey, single sign-on or a password and an authenticator code:
see [team accounts and single sign-on](team.md). This section describes the address itself and the owner's
password and code.

```
browser ── HTTPS ──▶ Cloudflare (TLS, rate limit on the sign-in path) ── tunnel (outbound only) ──▶
   /run/paas-console-public/http.sock (only the tunnel connector's group can open it)
      ──▶ unprivileged front (HTTPS-only redirect, HSTS, noindex) ──▶ broker (password + code, limits)
```

Without Cloudflare, the same listener can be reached through direct HTTPS (docs/network.md):
`sudo pctl ingress --apply --console` publishes Bridge at the web sign-in host once the password and the code
are set. The ingress removes every `Cf-*` header a visitor sends and passes the visitor's address from the
connection, so the origin's limits below work per address; Cloudflare's own rate limit is absent on that path.

- **Two factors on every sign-in:**
  - a password (at least 12 characters), stored as scrypt (N=2^15, r=8, p=1);
  - a 6-digit code from an authenticator app (RFC 6238, SHA-1, 30 s, one step of clock skew). A code
    is accepted once.
  - Both are checked on every attempt, and the answer never says which one was wrong.
- **Limits:**
  - Cloudflare blocks more than 5 sign-in requests per 10 s from one address (a zone rate-limiting rule).
  - The origin blocks an address for an hour after 5 failures in 15 minutes.
    An IPv6 network of one line (/64) counts as one address.
  - After 20 wrong passwords in an hour from anywhere, signing in with a password closes for an hour, and the owner
    is told (docs/notifications.md). Anybody on the internet can cause that, so it does not keep you out: passkeys,
    single sign-on and invitations stay open, and so does a password from an address somebody signed in from in
    the last 30 days.
  - SSH and WireGuard are never affected, and `pctl access web unlock` reopens.
- **No open port.** The tunnel connector dials out. The origin's address is not in DNS (a proxied CNAME
  to the tunnel), and the listener is a unix socket.
- **Separate sessions:**
  - a web session is a console token marked `web`, accepted only on the web host;
  - CLI, device and Access tokens are refused there, and a web token is refused everywhere else;
  - the configured role caps it live;
  - it lasts an hour for admin (4 h deploy, 12 h read), and Sign out ends it at once. Bridge shows when it ends,
    warns five minutes ahead and, once it has ended, says so on the sign-in page.
  - Bridge's Access page (admin) lists every open session (role, how it was opened, started, ends) and ends one,
    or all but the one asking, at once (`console.revoked`). It also shows the lockout state and the recent
    sign-ins and refused attempts.
- **Secrets** live in `/etc/paas/keys/weblogin.json` (root, 0600), which host checkpoints seal with the
  other keys. They are shown once on the owner's own terminal during setup, and never go to stdout JSON,
  the event log or Bridge.
- **Audit:** every session (`console.session via=web`) and every refusal (`console.signin_failed`) is an
  event.

What it does not protect against, honestly:
- a phished password *and* a phished live code (TOTP is not phishing-resistant; a passkey is, see
  [team.md](team.md));
- malware on the phone that holds the authenticator;
- a compromise of Cloudflare, which terminates TLS.

Owners who can run WireGuard should prefer it: anyone without a key sees nothing at all.

```bash
pctl access web host --host panel.example.org [--role admin|deploy|read]   # name and role; no sign-in yet
ssh -t root@<host> pctl access web setup     # in YOUR terminal: password twice, QR code, one code to confirm
pctl access web status                       # host, role, failures in the last hour, live sessions
pctl access web off                          # closes it at once and ends every web session
pctl access web unlock                       # clears blocks after failures
pctl users invite you@example.com --role admin   # an account with a passkey or single sign-on (docs/team.md)
```
The public name also needs a tunnel route to `unix:/run/paas-console-public/http.sock` and a proxied
CNAME to the tunnel. Anything else on the tunnel gets 404.

## Providers are modular

`pctl access status` reports each provider separately:
- `ssh` (always);
- `wireguard`;
- `cloudflare-access` (configured through the Cloudflare integration and `pctl domain`, for
  installations that already use Zero Trust).

An installation can enable any combination. The broker identifies the listener by its systemd
socket name (`loopback`, `tunnel`, `wg`) and applies that provider's rules only.

## Verification

- `tests/unit/test_wgaccess.py`: the registry, rendered configs, units, and the broker's device
  identity: unknown peer, wrong host, CLI token, token bound to device, downgrade, removal.
- `tests/realistic/private_access.sh`: runs in a VM, with simulated devices in network namespaces;
  9 of 9 scenarios pass:
  - a registered device;
  - an unregistered key (no handshake at all);
  - the interface-bound listener;
  - no forwarding (a container and a routed neighbour, with the drop counter);
  - device-bound tokens;
  - live device addition without interrupting another device;
  - revocation;
  - the SSH path.
- The security audit and `pctl net` treat the WireGuard port as platform-managed while access is
  enabled (UDP and that port only). Any other public listener is still a finding.
