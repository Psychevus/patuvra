# A TCP port for an app

Websites come in through the proxy, by their name. What does not speak HTTP, such as an MQTT broker, Git over SSH or a game server, needs a port of the server for itself:

```toml
[env.production.ports.mqtt]
port = 8883
to = 1883
service = "broker"
from = ["203.0.113.0/24", "2001:db8:7::/48"]
```

| | |
|---|---|
| `port` | the port that others connect to |
| `to` | the port the app listens on; without it the same number |
| `service` | which part of `compose.yaml`; without it the one that answers the web (`route_service`) |
| `from` | who may connect: addresses and networks, at most 200, or `"anyone"`. It has no default |
| `proxy_protocol` | `"v1"` or `"v2"`: the app is told who connects (see below) |

An environment may have 20 such tables. A port has one owner: `[defaults]` and previews cannot have one, a clone of the environment comes without them, and a second app that asks for the same
port is refused. A port moves to another app in one commit that changes both files.

## The server has to agree

Which ports apps may ask for at all is the server owner's decision. In `/etc/paas/platform.toml`:

```toml
[policy]
app_ports = [8883, "25565-25570"]
```

```console
$ sudo pctl ports --apply
apps may ask for: 8883/tcp, 25565:25570/tcp
opened in this server's firewall: 8883/tcp, 25565:25570/tcp
```

This opens them in `ufw`, and shuts those that the list names no more. It refuses a port on which another program listens already, because it would show that program to everybody. SSH's own port
and those of direct HTTPS cannot be given away. A firewall of your provider's in front of the server needs the same change by hand.

To let nobody but your own network get as far as the port, write the line yourself instead: `sudo ufw allow from 203.0.113.0/24 to any port 8883 proto tcp`.

## What happens then

* **`paas-ports.service` takes the connection** and looks at where it comes from. Who is not in `from` is turned away at once and gets not one byte from the app. The service runs as an account of
  its own that can read nothing of the platform's but the list of ports.
* **A new release gets a port only after it took a connection on it.** One that does not listen there fails its deploy, and the release before it goes on. From the switch on, new connections go to
  the new release. Those that are open stay with the old one until it is stopped, `drain_seconds` later: programs that stay connected should connect again by themselves.
* With `strategy = "canary"` the web is divided, and the ports are not: they go over when the canary is promoted.
* With several `replicas` of the web part, each new connection goes to the copy that has the fewest.
* While an app restarts, a new connection waits for up to 15 seconds instead of being refused.
* Taking somebody out of `from` also ends the connections they have.
* An update of the platform restarts the service when its code changed, and open connections end once.

At most 2,000 connections are open at a time, 1,000 of them at one port and 500 of those from one address (or one IPv6 network of 64 bits). What is beyond is turned away and counted.
If nobody read anything on all 2,000, the service would hold about half a gigabyte (measured: 500 MB, two thirds of it in the kernel); its limit is 768 MB. A quiet connection costs next to nothing.

## Who is connecting?

The app sees every connection come from the server itself. If it needs the visitor's address, for its log or for a ban, and understands the
[PROXY protocol](https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt), set `proxy_protocol`. The address then comes in front of the connection, in the form that the app expects: `"v1"` is a line
of text, `"v2"` is binary. An app that does not expect it takes it for a broken request, so set it on both sides in one commit.

## Encryption

The bytes are passed on as they are. The platform has certificates for names of websites only, so an app that wants TLS on its port brings its own certificate. Only TCP is passed on, not UDP.

## Looking at it

```console
$ sudo pctl ports
shop/production mqtt: port 8883 -> broker:1883  open
  from 203.0.113.0/24; 12 connections now, 340 since paas-ports.service started
  turned away in the last week, not in `from`: 198.51.100.7 (14 times, last 2026-12-30T09:12:40Z)
```

The doctor names a port to which nobody can connect and says why: the firewall, another program that has it, or the server's own list. The hourly audit knows these ports and reports others as before.
