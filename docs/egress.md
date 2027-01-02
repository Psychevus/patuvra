# Where an app may go

By default an app reaches everything on the internet, as on any server. `egress` in its `paas.toml` changes that:

```toml
[env.production]
egress = ["api.stripe.com:443", "*.googleapis.com:443", "10.20.0.0/16:5432"]
```

| | |
|---|---|
| `egress = "open"` | everywhere (the default) |
| `egress = "none"` | nowhere: its networks have no way out |
| `egress = [...]` | these places only |

An app that is taken over then has little use: it cannot fetch its tools, answer to whoever sent it, or carry your data anywhere but to the places in the list.

## What an entry may be

| Entry | Meaning |
|---|---|
| `api.example.com:443` | this name, whatever addresses it has |
| `*.example.com:443` | every name below it, not `example.com` itself |
| `203.0.113.7:5432` | one address |
| `10.20.0.0/16:5432` | a network |
| `api.example.com:8000-8009` | a range of ports: at most 10 for a name, any number for an address |
| `203.0.113.7:123/udp` | UDP; without it an entry is TCP |

At most 100 entries. The app's data services, its own other parts and its visitors need none. `pctl validate APP` says what is wrong with a list; changing it makes a new release, like
every other line of the file.

## Trying a list first

You rarely know every place an app goes to. So begin with

```toml
egress = ["api.stripe.com:443"]
egress_try = true
```

Nothing is refused then. After a day or a week, look at what would have been:

```console
$ sudo pctl egress shop
shop/production: refuses nothing yet, only notes it (egress_try)
  api.stripe.com:443  (198.51.100.7, 198.51.100.8)
  would be refused in the last week:
    hooks.example.net  last 2026-12-30T09:12:40Z, 14 times
    198.51.100.99:443  last 2026-12-30T09:12:41Z
```

Put what the app needs into the list and take `egress_try` out. Later the same command shows what was really refused, and the doctor names an app to which that happened in the last day: either
it needs one more place, or something in it goes where it should not.

## How it works

* **Addresses are rules in the kernel** (nftables table `inet paas_egress`), for the interfaces of the environment's networks. They are there before the first container of the release starts,
  and before Docker starts anything after a reboot. A release whose rules cannot be loaded is not started, and the one before it goes on.
* **Names are answered by this server.** Such an app asks `paas-names.service` (at `169.254.53.53`) and nobody else. For a name in the list it asks this server's own resolvers, tells the kernel
  the addresses, and only then tells the app. They stay open for a day after the app last asked. A name that is not in the list does not exist for the app, and nobody is asked for it: a question to
  a stranger's name server carries data out as well as a connection does.
* **A name opens nothing inside.** If a name in the list suddenly points to this server, to a private network or to the provider's own services (`169.254.169.254`), that address stays closed
  unless the list has it by itself.
* **What is refused is refused at once** ("connection refused", or no such name), so an app does not wait for its time limits.
* The scheduled jobs and the release command of the app have the same limits.
* While two releases run (a deploy, a canary), both lists count. The older one's ends with its containers.

If something else on the server throws the rules out (`nft flush ruleset`, a firewall that is set up anew), they are loaded again within a minute, and `pctl audit` calls it a high finding until then.
If `paas-names.service` does not run, the doctor says so: these apps then find no name, and nothing opens.

Containers reach nothing else of this server. The installer and every upgrade write the line that lets these questions through ufw; if you look after the firewall yourself (`--no-harden`), add it
once: `sudo ufw insert 1 allow in from 172.30.0.0/16 to 169.254.53.53 port 15353`. A release that would find no name for want of it is not started, and the error has this command.

## What it does not do

* It goes by addresses, not by what is said over a connection. Two names that share one address (a CDN, a cloud's front end) cannot be told apart: with one of them open, the other can be reached
  at that address. A list is narrower with names that have addresses of their own.
* The front door is in the app's network, so an app can ask it for the other apps of this server, as any visitor can.
* No IPv6: containers have none here.
* It limits containers, not builds. What a build fetches is limited by [its own rules](autodeploy.md).
* **Before you go back to 0.27 or older, take the lists out and deploy.** Those versions know neither the rules nor the name server: such an app finds no name any more, and after a reboot nothing limits it.
