# MCP: let AI clients read your server (and prepare rollbacks for you)

The platform speaks the [Model Context Protocol](https://modelcontextprotocol.io). An AI client (Claude, ChatGPT,
Cursor, VS Code, Claude Code, Gemini CLI and others) can then answer questions about your server with real data:
what is unhealthy, why the last deploy failed, how much memory is left, which release is live. With your
permission it can also **prepare** a rollback, which waits for you to confirm in Bridge.

There are two ways in:

| | Remote (HTTPS) | Local (stdio) |
|---|---|---|
| For | any client, on any machine, including claude.ai and ChatGPT | an agent running on the server itself, or over SSH |
| Sign-in | the client opens Bridge in your browser and you approve it | the operating-system user that runs `pctl` |
| Turn on | `sudo pctl mcp remote on --host mcp.example.org --bridge https://bridge.example.org` | nothing: `pctl mcp` |

Both offer the same tools. Nothing here can change the platform by itself.

## Remote MCP

### Turn it on
1. Pick a host name for the MCP endpoint, for example `mcp.example.org`. It must be different from Bridge's
   name: the MCP name answers the MCP endpoint and its sign-in endpoints and **nothing else** (no Bridge page,
   no console API), and Bridge's names never answer MCP.
2. Turn it on over SSH:
   ```
   sudo pctl mcp remote on --host mcp.example.org --bridge https://bridge.example.org [--role read]
   ```
   `--bridge` is where people sign in to Bridge (your Cloudflare Access name, the web sign-in name, the
   WireGuard name, or `http://127.0.0.1:17070` when you reach Bridge through an SSH tunnel). `--role read` keeps
   every agent read-only; the default, `deploy`, lets you allow an agent to prepare rollbacks.
   Or, as an admin, from Bridge: **Access > AI clients > Turn on** with the host name and the most an agent may
   do. Bridge takes the address you are signed in on as `--bridge`, so turn it on from the address people will
   sign in on. **Turn off** there disconnects every client.
3. Route the name to the console's public listener, like Bridge's own. When the Cloudflare integration is
   connected and the tunnel runs from its token, `remote on` does this itself: it adds the name to the tunnel
   just before the rule that would otherwise answer for it (a wildcard or the catch-all), keeps every other rule,
   and creates a proxied DNS record only when no record or wildcard already points at the tunnel. A name that
   is already routed elsewhere, or a DNS record that points elsewhere, is left alone and reported. `remote off`
   (or a new `--host`) takes the route away again; `--no-route` leaves the tunnel and DNS to you. By hand:
   - **Cloudflare Tunnel:** Zero Trust > Networks > Tunnels > your tunnel > Public hostnames: add
     `mcp.example.org` with service `unix:/run/paas-console-public/http.sock`. Do **not** put a Cloudflare
     Access application on that name: AI clients cannot pass an Access login; the endpoint has its own sign-in.

`pctl mcp remote status` shows the address and the connected clients; `pctl mcp remote off` turns it off and
disconnects every client.

### Connect a client
Give the client the address `https://mcp.example.org/mcp`.

- **claude.ai / Claude Desktop:** Settings > Connectors > Add custom connector.
- **Claude Code:** `claude mcp add --transport http patuvra https://mcp.example.org/mcp`
- **ChatGPT, Cursor, VS Code, Gemini CLI:** add a remote (streamable HTTP) MCP server with that address.

The client opens Bridge in your browser. Sign in as usual. Bridge shows who is asking, who vouches for that
name, what it may do, and where your browser will return. Choose **Read only** or **Read and propose**, then
**Allow**. The client is connected. It appears under **Access > AI clients**, where you can disconnect it at any
time.

For a client that cannot sign in but can send a header, an admin can make a **connection key** (Access > AI
clients > Connection key, or `sudo pctl mcp key "Laptop" --role read --days 90`). It is shown once; send it as
`Authorization: Bearer <key>`.

### What an agent can and cannot do
| Scope | It may | It may never |
|---|---|---|
| `read` | everything Bridge shows: status, doctor findings, readiness, recovery, drift, capacity, signals, releases, events, logs (secrets removed, logs marked as untrusted data) | read a secret, a key or a token; change anything |
| `propose` | also prepare a rollback | carry it out: a prepared rollback waits for a person (Bridge or `sudo pctl confirm <id>`) and expires after 15 minutes |

Admin is never granted to an agent. Approving needs a deploy or admin session in Bridge, and an agent never gets
more than the session that approved it. Approving a client and making a connection key give a way in that
outlives the session, so from a web sign-in session Bridge asks for you once more: your passkey, or the next code of
your authenticator app ([team.md](team.md#it-is-you-once-more)). Declining never asks.

### How it is protected
- **Standards.** OAuth 2.1 as the MCP authorization specification (2026-07-28) describes it: protected resource
  metadata (RFC 9728), authorization server metadata (RFC 8414), client ID metadata documents, dynamic client
  registration for older clients (RFC 7591), PKCE with S256 only, resource indicators (RFC 8707) and `iss` in
  the authorization response (RFC 9207). Both the current protocol (per-request metadata, `server/discover`)
  and the earlier `initialize` handshake (2025-03-26 to 2025-11-25) are served on the same endpoint.
- **Sign-in is Bridge's.** There is no second password. Whatever protects Bridge (WireGuard, Cloudflare Access,
  password and code) protects the approval.
- **Tokens.** Random, stored only as SHA-256 hashes in a root-only file, valid only for this server's MCP
  address. Access tokens last one hour. Refresh tokens last 30 days and change on every use; if an old one is
  presented again, the whole connection is ended (someone copied it). Authorization codes last 60 seconds and
  work once; a second use also ends the connection.
- **Clients.** Redirect addresses are checked exactly (a loopback address may change its port, as native apps
  do); `javascript:`, `data:`, plain `http` to other machines and fragments are refused. A client that publishes
  a metadata document is fetched over HTTPS from a public address only, with no redirects and at most 8 KB;
  Bridge names the domain that vouches for it. A self-registered name is shown as "not verified".
- **No browsers.** Any request with an `Origin` header is refused; there is no CORS. Web pages cannot call the
  endpoint with your sign-in.
- **Limits.** 120 calls a minute per client; at most 100 connected clients. For each address: 20 failed token requests
  in 10 minutes, 10 new client registrations an hour, 30 metadata documents in 10 minutes (one at a time, each for 10
  seconds at most) and 5 sign-ins that wait for their approval. Beyond 200 waiting sign-ins or 200 clients nobody uses,
  the oldest makes room, so nobody can fill these lists and keep you out. An IPv6 /64 is one address.
- **Audit.** Connecting, declining, disconnecting, connection keys, refresh-token reuse and every prepared
  rollback are events in Activity. Bridge shows when each client was last used and how many calls it made.

### Files
| Path | Holds |
|---|---|
| `/var/lib/paas/mcp/remote.json` | on or off, the host name, the Bridge address, the highest role |
| `/var/lib/paas/mcp/oauth.json` | clients, waiting sign-ins, connected clients and token hashes (root, 0600) |

## Local MCP (stdio)
`pctl mcp` speaks MCP on standard input and output, with the role of the operating-system user that runs it
(`paas-ops` read, `paas-deploy` deploy). Rollback proposals also need `PAAS_MCP_ALLOW_MUTATIONS=1`. Example for
an agent on your own machine: `ssh -T patuvra-agent@server sudo pctl mcp`.
